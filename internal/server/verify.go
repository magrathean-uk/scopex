package server

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	// pdfTimeout bounds the reading of one PDF, which can be made to take long.
	pdfTimeout = 3 * time.Second
	// maxPresenters bounds the live presenter tokens of one grant.
	maxPresenters = 20
	presenterTTL  = 24 * time.Hour
)

type testerResponse struct {
	Nonce     []byte `json:"nonce"`
	Signature []byte `json:"signature"`
}

func (s *Server) testerNonce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		failed(w, r, errInvalid)
		return
	}
	now := s.now()
	nonce, err := verify.NewTesterNonce()
	if err != nil {
		failed(w, r, err)
		return
	}
	s.nonces.PutFor(clientKey(s.clientIP(r)), anonymousQuota, authz.Hash(nonce), nonce, now, challengeTTL)
	writeJSON(w, http.StatusOK, map[string]any{"nonce": nonce[:], "expires_at": now.Add(challengeTTL)})
}

func (s *Server) useTesterNonce(input *testerResponse) *verify.TesterProof {
	if input == nil {
		return nil
	}
	proof := &verify.TesterProof{Audience: s.cfg.PublicOrigin, Signature: input.Signature}
	if len(input.Nonce) == len(verify.TesterNonce{}) {
		nonce, ok := s.nonces.Take(authz.Hash(input.Nonce), s.now(), func(verify.TesterNonce) bool { return true })
		if ok {
			proof.ExpectedNonce = nonce
		}
	}
	return proof
}

// verifyGrant answers with the verdict of the core verifier. It holds no log
// transaction while it checks, because anybody can send a large bundle.
func (s *Server) verifyGrant(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Bundle         jsontext.Value  `json:"bundle,omitempty"`
		PDF            []byte          `json:"pdf,omitempty"`
		GrantID        string          `json:"grant_id,omitempty"`
		PresenterToken string          `json:"presenter_token,omitempty"`
		Target         string          `json:"target"`
		Activity       grant.Activity  `json:"activity,omitempty"`
		TesterProof    *testerResponse `json:"tester_proof,omitempty"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	presenter := len(input.Bundle) == 0 && len(input.PDF) == 0
	if input.Target == "" || len(input.Target) > 4096 || (len(input.Bundle) != 0 && len(input.PDF) != 0) ||
		(!presenter && (input.GrantID != "" || input.PresenterToken != "")) ||
		(presenter && (!grant.ValidID(input.GrantID) || !authz.ValidToken(input.PresenterToken))) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	if presenter {
		if err := s.validatePresenter(ctx, input.GrantID, input.PresenterToken); err != nil {
			failed(w, r, err)
			return
		}
		// Somebody else holds the token: it has a budget of its own.
		digest := authz.Digest(input.PresenterToken)
		if ok, wait := s.accountRate.AllowWait("presenter:"+encodeURL(digest[:]), s.now()); !ok {
			rateLimited(w, r, wait)
			return
		}
	}
	client := clientKey(s.clientIP(r))
	finished, ok := s.gate.started.take(client, verificationsPerClient, maxStarted)
	if !ok {
		busy(w, r)
		return
	}
	defer finished()
	release, ok := s.gate.verifications.take(client, verificationsPerClient, maxVerifications)
	if !ok {
		busy(w, r)
		return
	}
	defer release()

	wire := []byte(input.Bundle)
	if len(input.PDF) != 0 {
		limited, cancel := context.WithTimeout(ctx, pdfTimeout)
		attachment, err := pdfcarrier.Extract(limited, input.PDF)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			busy(w, r) // This says nothing about the file.
			return
		}
		if err != nil {
			writeJSON(w, http.StatusOK, verify.Verdict{V: verify.VerdictVersion, Status: verify.Invalid, Reasons: []verify.Reason{verify.SchemaInvalid}})
			return
		}
		wire = attachment
	}

	var lookupErr error
	policy := verify.Policy{
		LogOrigin: s.cfg.LogOrigin, LogVerifierKey: s.signer.VerifierKey(), WebAuthn: s.webPolicy, Activity: input.Activity,
		RevocationStatus: verify.RevocationStatusFunc(func(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
			status, err := s.lookupStatus(ctx, q)
			lookupErr = err
			return status, err
		}),
		KeyIdentity: identityWithoutSlot{verify.DNSIdentity{Resolver: s.resolver}, release},
	}
	proof := s.useTesterNonce(input.TesterProof)
	var result verify.Verdict
	if presenter {
		issued, err := evidence.Build(ctx, s.log, input.GrantID)
		if err != nil {
			failed(w, r, err)
			return
		}
		issued.IdentityEvidence = nil
		result = verify.Verify(ctx, issued, input.Target, s.now(), policy, proof)
		result.Untrusted = nil
	} else {
		result = verify.VerifyBytes(ctx, wire, input.Target, s.now(), policy, proof)
	}
	// A bundle that this log does not know keeps its verdict, which says that the
	// revocation is unverified. A log that cannot answer is a failure of ours.
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) && !errors.Is(lookupErr, evidence.ErrRevocationQuery) {
		failed(w, r, lookupErr)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// identityWithoutSlot gives the place of a verification back before it asks name
// servers. The costly checks are done by then, and an organisation with slow
// name servers must not keep others from being verified. The work slot stays
// taken, so maxStarted bounds how many wait.
type identityWithoutSlot struct {
	verify.KeyIdentityVerifier
	release func()
}

func (i identityWithoutSlot) VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) verify.KeyIdentityResult {
	i.release()
	return i.KeyIdentityVerifier.VerifyKeys(ctx, org, fingerprints)
}

func (s *Server) validatePresenter(ctx context.Context, grantID, token string) error {
	hash := authz.Digest(token)
	var stored []byte
	err := s.state.QueryRowContext(ctx, `SELECT digest FROM server_presenters
		WHERE grant_id=? AND digest=? AND expires>?`, grantID, hash[:], s.now().Unix()).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !authz.Equal(hash[:], stored)) {
		return store.ErrNotFound
	}
	return err
}

func (s *Server) createPresenter(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("grant")
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	g, err := s.getIssued(ctx, d.id, d.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	// A token remains usable to obtain an expired or revoked verdict until
	// its own short expiry. It never authenticates a private grant read.
	now := s.now()
	expires := now.Add(presenterTTL).Truncate(time.Second)
	token := issuedToken{ID: opaqueID("presenter"), Token: authz.Token()}
	hash := authz.Digest(token.Token)
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM server_presenters WHERE grant_id=? AND expires<=?", id, now.Unix()); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO server_presenters(id,grant_id,digest,expires,creator)
			SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM server_presenters WHERE grant_id=?)<?`,
			token.ID, g.Grant.GrantID, hash[:], expires.Unix(), presenterCreator(a), id, maxPresenters)
		if err := affected(result, err); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			var first int64
			if err := tx.QueryRowContext(ctx, "SELECT min(expires) FROM server_presenters WHERE grant_id=?", id).Scan(&first); err != nil {
				return err
			}
			retryAfter(w, time.Unix(first, 0).Sub(now))
			return errQuota
		}
		return s.audit(ctx, tx, a, "grant.presenter.add", id+"/"+token.ID)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		issuedToken
		ExpiresAt time.Time `json:"expires_at"`
	}{token, expires})
}

// presenterCreator tells the owners of a grant apart. The audit trail names the
// member of the organisation.
func presenterCreator(a actor) string {
	if a.tester != "" {
		return "tester"
	}
	return "organisation"
}

type presenterView struct {
	ID        string    `json:"token_id"`
	Creator   string    `json:"creator"`
	ExpiresAt time.Time `json:"expires_at"`
}

// listPresenters shows both owners every live token of the grant, so that each
// can end one that the other created.
func (s *Server) listPresenters(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("grant")
	ctx := r.Context()
	if _, err := s.getDraft(ctx, id, a); err != nil {
		failed(w, r, err)
		return
	}
	rows, err := s.state.QueryContext(ctx, `SELECT id,creator,expires FROM server_presenters
		WHERE grant_id=? AND expires>? ORDER BY expires,id`, id, s.now().Unix())
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	presenters := []presenterView{}
	for rows.Next() {
		var p presenterView
		var expires int64
		if err := rows.Scan(&p.ID, &p.Creator, &expires); err != nil {
			failed(w, r, err)
			return
		}
		p.ExpiresAt = time.Unix(expires, 0).UTC()
		presenters = append(presenters, p)
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"presenters": presenters})
}

// revokePresenter ends the token in the path, or all tokens of the grant if the
// path names none.
func (s *Server) revokePresenter(w http.ResponseWriter, r *http.Request, a actor) {
	id, token := r.PathValue("grant"), r.PathValue("token_id")
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	if _, err := s.getDraft(ctx, id, a); err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		ended, err := deletePresenters(ctx, tx, id, token)
		if err != nil {
			return err
		}
		if token != "" && len(ended) == 0 {
			return store.ErrNotFound
		}
		for _, tokenID := range ended {
			if err := s.audit(ctx, tx, a, "grant.presenter.revoke", id+"/"+tokenID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func deletePresenters(ctx context.Context, tx *sql.Tx, grantID, tokenID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, "DELETE FROM server_presenters WHERE grant_id=? AND (?='' OR id=?) RETURNING id",
		grantID, tokenID, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ended []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ended = append(ended, id)
	}
	return ended, rows.Err()
}

func (s *Server) getIssued(ctx context.Context, id, org string) (store.IssuedGrant, error) {
	var result store.IssuedGrant
	err := s.log.View(ctx, func(r store.Reader) error {
		var err error
		result, err = r.Grant(id)
		if err == nil && result.Grant.OrgID != org {
			return store.ErrNotFound
		}
		return err
	})
	return result, err
}

func privateBundle(reader store.Reader, id string, cp store.Checkpoint) ([]byte, error) {
	b, err := evidence.FromSnapshot(reader, id, cp)
	if err != nil {
		return nil, err
	}
	b.IdentityEvidence = nil
	return b.Canonical()
}

func (s *Server) verifyRoutes() {
	s.mux.HandleFunc("POST /v1/grants/{grant}/presenters", withoutBody(s.ownerRoute(true, s.createPresenter)))
	s.mux.HandleFunc("GET /v1/grants/{grant}/presenters", s.ownerRoute(false, s.listPresenters))
	s.mux.HandleFunc("DELETE /v1/grants/{grant}/presenters", withoutBody(s.ownerRoute(true, s.revokePresenter)))
	s.mux.HandleFunc("DELETE /v1/grants/{grant}/presenters/{token_id}", withoutBody(s.ownerRoute(true, s.revokePresenter)))
	s.mux.HandleFunc("GET /v1/verify/nonce", s.testerNonce)
	s.mux.HandleFunc("POST /v1/verify", s.whileSigning(s.verifyGrant))
}

// presenterSchema holds the tokens that allow verification of one grant.
const presenterSchema = `
CREATE TABLE IF NOT EXISTS server_presenters (
	id TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES server_drafts(id),
	digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
	expires INTEGER NOT NULL,
	creator TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX IF NOT EXISTS server_presenters_by_grant ON server_presenters(grant_id, expires);`
