package server

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/verify"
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

func (s *Server) verifyGrant(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Bundle         jsontext.Value  `json:"bundle,omitempty"`
		GrantID        string          `json:"grant_id,omitempty"`
		PresenterToken string          `json:"presenter_token,omitempty"`
		Target         string          `json:"target"`
		TesterProof    *testerResponse `json:"tester_proof,omitempty"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.Target == "" || len(input.Target) > 4096 ||
		(len(input.Bundle) > 0 && (input.GrantID != "" || input.PresenterToken != "")) ||
		(len(input.Bundle) == 0 && (!grant.ValidID(input.GrantID) || !authz.ValidToken(input.PresenterToken))) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	presenter := len(input.Bundle) == 0
	var supplied bundle.Bundle
	if presenter {
		if err := s.validatePresenter(ctx, input.GrantID, input.PresenterToken); err != nil {
			failed(w, r, err)
			return
		}
		// Somebody else holds the token: it has a budget of its own.
		digest := authz.Digest(input.PresenterToken)
		if !s.accountRate.Allow("presenter:"+encodeURL(digest[:]), s.now()) {
			rateLimited(w, r)
			return
		}
	} else {
		var err error
		supplied, err = bundle.Decode(input.Bundle)
		if err != nil {
			writeJSON(w, http.StatusOK, verify.Verdict{V: verify.VerdictVersion, Status: verify.Invalid, Reasons: []verify.Reason{verify.SchemaInvalid}})
			return
		}
	}
	proof := s.useTesterNonce(input.TesterProof)
	var result verify.Verdict
	err := s.log.View(ctx, func(view store.Reader) error {
		if presenter {
			cp, err := view.LatestCheckpoint()
			if err != nil {
				return err
			}
			supplied, err = evidence.FromSnapshot(view, input.GrantID, cp)
			if err != nil {
				return err
			}
		}
		now := s.now()
		policy := verify.Policy{
			LogOrigin: s.cfg.LogOrigin, LogVerifierKey: s.signer.VerifierKey(), WebAuthn: s.webPolicy,
			RevocationStatus: verify.RevocationStatusFunc(func(_ context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
				return evidence.Status(view, q, s.signer, now)
			}),
		}
		if presenter {
			supplied.IdentityEvidence = nil
		}
		result = verify.Verify(ctx, supplied, input.Target, now, policy, proof)
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	if presenter {
		result.Untrusted = nil
	}
	writeJSON(w, http.StatusOK, result)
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
	expires := now.Add(24 * time.Hour).Truncate(time.Second)
	token := issuedToken{ID: opaqueID("presenter"), Token: authz.Token()}
	hash := authz.Digest(token.Token)
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM server_presenters WHERE grant_id=? AND expires<=?", id, now.Unix()); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO server_presenters(id,grant_id,digest,expires)
			SELECT ?,?,?,? WHERE (SELECT count(*) FROM server_presenters WHERE grant_id=?)<20`,
			token.ID, g.Grant.GrantID, hash[:], expires.Unix(), id)
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return store.ErrConflict
			}
			return err
		}
		return s.audit(ctx, tx, a, "grant.presenter.add", id)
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

func (s *Server) revokePresenter(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("grant")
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
		result, err := tx.ExecContext(ctx, "DELETE FROM server_presenters WHERE grant_id=? AND id=?",
			id, r.PathValue("token_id"))
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.presenter.revoke", id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	s.mux.HandleFunc("DELETE /v1/grants/{grant}/presenters/{token_id}", withoutBody(s.ownerRoute(true, s.revokePresenter)))
	s.mux.HandleFunc("GET /v1/verify/nonce", s.testerNonce)
	s.mux.HandleFunc("POST /v1/verify", s.verifyGrant)
}

// presenterSchema holds the tokens that allow verification of one grant.
const presenterSchema = `
CREATE TABLE IF NOT EXISTS server_presenters (
	id TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES server_drafts(id),
	digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
	expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_presenters_by_grant ON server_presenters(grant_id, expires);`
