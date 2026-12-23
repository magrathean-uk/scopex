package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type draftRequest struct {
	OrgID       string            `json:"org_id,omitempty"`
	TesterID    string            `json:"tester_id,omitempty"`
	Targets     []grant.Target    `json:"targets"`
	Exclusions  []grant.Exclusion `json:"exclusions"`
	NotBefore   time.Time         `json:"not_before"`
	NotAfter    time.Time         `json:"not_after"`
	Activities  []grant.Activity  `json:"activities"`
	Constraints grant.Constraints `json:"constraints"`
	Contact     string            `json:"contact"`
	Notes       string            `json:"notes"`
}

func (s *Server) createDraft(w http.ResponseWriter, r *http.Request, a actor) {
	var input draftRequest
	if !readJSON(w, r, &input) {
		return
	}
	body, err := s.saveDraft(r, a, input)
	if err != nil {
		failed(w, r, err)
		return
	}
	writeRaw(w, http.StatusCreated, body)
}

func (s *Server) saveDraft(r *http.Request, a actor, input draftRequest) ([]byte, error) {
	ctx := r.Context()
	org, testerID := a.org, a.tester
	if org == "" {
		if input.TesterID != "" || !grant.ValidID(input.OrgID) {
			return nil, errInvalid
		}
		org = input.OrgID
	} else {
		if input.OrgID != "" || !grant.ValidID(input.TesterID) {
			return nil, errInvalid
		}
		testerID = input.TesterID
	}
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return nil, err
	}
	defer unlock()
	tester, err := s.tester(ctx, testerID)
	if err != nil {
		return nil, err
	}
	if a.tester != "" {
		// Testers draft only for organisations that allowed their key.
		if err := s.testerAllowed(ctx, org, tester.PublicKey); err != nil {
			return nil, err
		}
	}
	var orgDomains []string
	err = s.log.View(ctx, func(reader store.Reader) error {
		organisation, err := reader.Organisation(org)
		orgDomains = organisation.Entry.Domains
		return err
	})
	if err != nil {
		return nil, err
	}
	required, err := s.minimumSigners(ctx, org)
	if err != nil {
		return nil, err
	}
	g, err := grant.New(grant.Grant{
		LogOrigin: s.cfg.LogOrigin, OrgID: org, OrgDomains: orgDomains, Tester: tester,
		Targets: input.Targets, Exclusions: input.Exclusions, NotBefore: input.NotBefore,
		NotAfter: input.NotAfter, Activities: input.Activities, Constraints: input.Constraints,
		Contact: input.Contact, Notes: input.Notes,
	}, s.now())
	if err != nil {
		return nil, errInvalid
	}
	body, err := g.Canonical()
	if err != nil {
		return nil, err
	}
	a.org = org
	// The drafts that a tester made must not stop the organisation from drafting
	// for that tester.
	accountLimit, keyLimit, orgLimit := math.MaxInt, maxDraftsPerOrg, maxDraftsPerOrg
	if a.tester != "" {
		accountLimit, keyLimit, orgLimit = maxDraftsPerTester, maxDraftsPerTester, maxDraftsByTesters
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := s.sweepDrafts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO server_drafts(id,org,tester,canonical,signers,expires,expires_at,created)
			SELECT ?,?,?,?,?,?,?,?
			WHERE (SELECT count(*) FROM server_drafts WHERE tester=? AND published=0)<?
			AND (SELECT count(*) FROM server_drafts AS d JOIN server_testers AS t ON t.id=d.tester
				WHERE d.org=? AND d.published=0 AND t.public_key=?)<?
			AND (SELECT count(*) FROM server_drafts WHERE org=? AND published=0)<?`,
			g.GrantID, org, testerID, body, required, g.NotAfter.Unix(), g.NotAfter.Format(timeFormat), s.now().Unix(),
			testerID, accountLimit, org, tester.PublicKey, keyLimit, org, orgLimit)
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errQuota
			}
			return err
		}
		return s.audit(ctx, tx, a, "grant.draft.create", g.GrantID)
	})
	return body, err
}

// unissued finds a draft of the caller's organisation and refuses one that is
// in the log. The caller holds s.writes.
func (s *Server) unissued(ctx context.Context, a actor, id string) (draft, error) {
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		return d, err
	}
	if _, err := s.getIssued(ctx, d.id, d.org); err == nil {
		return d, store.ErrConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return d, err
	}
	return d, nil
}

func (s *Server) discardDraft(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	if err := s.requireSigner(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	d, err := s.unissued(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := deleteDrafts(ctx, tx, `SELECT ?`, d.id); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.draft.discard", d.id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) withdrawApproval(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	d, err := s.unissued(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=? AND principal=?", d.id, a.principal)
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.sign.withdraw", d.id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type draftSummary struct {
	ID        string    `json:"grant_id"`
	ExpiresAt time.Time `json:"not_after"`
	Signers   int       `json:"minimum_signers"`
}

func (s *Server) pendingDrafts(w http.ResponseWriter, r *http.Request, a actor) {
	q, err := query(r, "cursor", "limit")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	rows, err := s.state.QueryContext(ctx, `SELECT seq,id,expires_at,signers FROM server_drafts
		WHERE org=? AND published=0 AND expires>=? AND created>=? AND seq>? ORDER BY seq LIMIT ?`,
		a.org, s.now().Unix(), s.now().Add(-draftLifetime).Unix(), cursor, limit+1)
	if err != nil {
		failed(w, r, err)
		return
	}
	var more bool
	result := make([]draftSummary, 0, limit)
	for rows.Next() {
		if int64(len(result)) >= limit {
			more = true
			break
		}
		var d draftSummary
		var expires string
		if err := rows.Scan(&cursor, &d.ID, &expires, &d.Signers); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		d.ExpiresAt, err = time.Parse(timeFormat, expires)
		if err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		result = append(result, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	pending := make([]draftSummary, 0, len(result))
	err = s.log.View(ctx, func(reader store.Reader) error {
		now := s.now()
		for _, d := range result {
			if !now.Before(d.ExpiresAt) {
				continue
			}
			if _, err := reader.Grant(d.ID); errors.Is(err, store.ErrNotFound) {
				pending = append(pending, d)
			} else if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"drafts": pending, "next_cursor": cursor, "has_more": more})
}

type issuedSummary struct {
	ID           string       `json:"grant_id"`
	Digest       canon.Digest `json:"grant_digest"`
	IssuedAt     time.Time    `json:"issued_at"`
	NotBefore    time.Time    `json:"not_before"`
	NotAfter     time.Time    `json:"not_after"`
	SignerKeyIDs []string     `json:"signer_key_ids"`
	RevokedAt    *time.Time   `json:"revoked_at"`
}

func summariseIssued(issued store.IssuedGrant) issuedSummary {
	summary := issuedSummary{ID: issued.Grant.GrantID, Digest: issued.Entry.GrantDigest, IssuedAt: issued.Entry.IssuedAt,
		NotBefore: issued.Grant.NotBefore, NotAfter: issued.Grant.NotAfter, SignerKeyIDs: issued.Entry.SignerKeyIDs}
	if issued.Revocation != nil {
		summary.RevokedAt = &issued.Revocation.Entry.RevokedAt
	}
	return summary
}

// monitorDigest reads a grant digest as `scopex monitor follow` prints it (hex),
// as JSON output, webhooks and this listing write it (padded base64), or as the
// other routes take it (unpadded base64url).
func monitorDigest(raw string) (canon.Digest, bool) {
	if digest, err := hex.DecodeString(raw); err == nil && len(digest) == len(canon.Digest{}) {
		return canon.Digest(digest), true
	}
	if digest, err := base64.StdEncoding.Strict().DecodeString(raw); err == nil && len(digest) == len(canon.Digest{}) {
		return canon.Digest(digest), true
	}
	return pathDigest(raw)
}

// issuedGrants lists the organisation's issued grants, or the one grant with
// the given digest, so that a public log event can be traced to a grant ID.
func (s *Server) issuedGrants(w http.ResponseWriter, r *http.Request, a actor) {
	q, err := query(r, "cursor", "limit", "digest")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	grants := make([]issuedSummary, 0)
	if q.Has("digest") {
		digest, ok := monitorDigest(q.Get("digest"))
		if !ok || q.Has("cursor") || q.Has("limit") {
			failed(w, r, errInvalid)
			return
		}
		err := s.log.View(ctx, func(reader store.Reader) error {
			issued, err := reader.GrantByDigest(a.org, digest)
			if err == nil {
				grants = append(grants, summariseIssued(issued))
			}
			return err
		})
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			failed(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "next_cursor": cursor, "has_more": false})
		return
	}
	// The log decides what is issued: the published flag can lag behind it.
	rows, err := s.state.QueryContext(ctx, "SELECT seq,id FROM server_drafts WHERE org=? AND seq>? ORDER BY seq LIMIT ?",
		a.org, cursor, limit+1)
	if err != nil {
		failed(w, r, err)
		return
	}
	var more bool
	ids := make([]string, 0, limit)
	for rows.Next() {
		if int64(len(ids)) >= limit {
			more = true
			break
		}
		var id string
		if err := rows.Scan(&cursor, &id); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	err = s.log.View(ctx, func(reader store.Reader) error {
		for _, id := range ids {
			issued, err := reader.Grant(id)
			if errors.Is(err, store.ErrNotFound) {
				continue // Still a draft.
			}
			if err != nil {
				return err
			}
			grants = append(grants, summariseIssued(issued))
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants, "next_cursor": cursor, "has_more": more})
}

func (s *Server) readGrant(w http.ResponseWriter, r *http.Request, a actor) {
	d, err := s.getDraft(r.Context(), r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	writeRaw(w, http.StatusOK, d.body)
}

func (s *Server) readBundle(w http.ResponseWriter, r *http.Request, a actor) {
	d, err := s.getDraft(r.Context(), r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	var raw []byte
	err = s.log.View(r.Context(), func(view store.Reader) error {
		checkpoint, err := view.LatestCheckpoint()
		if err != nil {
			return err
		}
		raw, err = privateBundle(view, d.id, checkpoint)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

type keySelection struct {
	KeyID string `json:"key_id"`
}

type signingRequest struct {
	Signature    sig.Envelope `json:"signature"`
	Ceremony     string       `json:"ceremony_id,omitempty"`
	CredentialID []byte       `json:"credential_id,omitempty"`
}

func (s *Server) signOptions(w http.ResponseWriter, r *http.Request, a actor) {
	var input keySelection
	if !readJSON(w, r, &input) {
		return
	}
	ctx := r.Context()
	d, g, err := s.pending(ctx, a, r.PathValue("grant"))
	if err != nil {
		failed(w, r, err)
		return
	}
	owner, key, err := s.approvalKey(ctx, a, input.KeyID)
	if err != nil {
		failed(w, r, err)
		return
	}
	if key.Entry.Alg != sig.WebAuthn || g.IssuedAt.Before(key.Entry.AddedAt) {
		failed(w, r, store.ErrConflict)
		return
	}
	c := ceremony{purpose: signGrant, grantID: d.id, keyID: key.Entry.KeyID, challenge: sig.PurposeGrant.Challenge(canon.Sum(d.body))}
	s.sendSignOptions(w, r, a, c, owner)
}

func (s *Server) pending(ctx context.Context, a actor, id string) (draft, grant.Grant, error) {
	d, err := s.getDraft(ctx, id, a)
	if err != nil {
		return d, grant.Grant{}, err
	}
	g, err := grant.Decode(d.body)
	if err != nil {
		return d, g, err
	}
	// A draft of an older format cannot be signed any more: it has to be made again.
	if g.V != grant.Version || !s.now().Before(g.NotAfter) {
		return d, g, store.ErrConflict
	}
	if _, err := s.getIssued(ctx, d.id, d.org); err == nil {
		return d, g, store.ErrConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return d, g, err
	}
	return d, g, nil
}

type signOptionsResponse struct {
	CeremonyID    string        `json:"ceremony_id"`
	Challenge     canon.Digest  `json:"challenge"`
	Algorithm     sig.Algorithm `json:"alg"`
	RPID          string        `json:"rp_id,omitempty"`
	Credential    []byte        `json:"credential_id,omitempty"`
	TimeoutMillis int64         `json:"timeout_ms"`
	RevokedAt     time.Time     `json:"revoked_at,omitzero"`
}

func (s *Server) sendSignOptions(w http.ResponseWriter, r *http.Request, a actor, c ceremony, owner keyOwner) {
	if err := s.giveCeremony(r, a, &c); err != nil {
		failed(w, r, err)
		return
	}
	result := signOptionsResponse{CeremonyID: c.id, Challenge: c.challenge, Algorithm: owner.algorithm,
		Credential: owner.credential, TimeoutMillis: challengeTTL.Milliseconds(), RevokedAt: c.at}
	if owner.algorithm == sig.WebAuthn {
		result.RPID = s.webPolicy.RPID
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) signatureFor(input signingRequest, owner keyOwner, key store.Key, purpose sig.Purpose, digest canon.Digest) (sig.Envelope, error) {
	env := input.Signature
	if env.Alg != key.Entry.Alg || env.KeyID != owner.keyID {
		return sig.Envelope{}, errInvalid
	}
	if env.Alg == sig.WebAuthn {
		if len(input.CredentialID) == 0 || !authz.Equal(input.CredentialID, owner.credential) {
			return sig.Envelope{}, errInvalid
		}
		if sig.Verify(env, key.Entry.PublicKey, purpose, digest, s.webPolicy) == nil {
			return env, nil
		}
		normal, err := sig.CanonicalES256Signature(env.Signature)
		if err != nil {
			return sig.Envelope{}, errInvalid
		}
		env.Signature = normal
	} else if len(input.CredentialID) != 0 {
		return sig.Envelope{}, errInvalid
	}
	if sig.Verify(env, key.Entry.PublicKey, purpose, digest, s.webPolicy) != nil {
		return sig.Envelope{}, errInvalid
	}
	return env, nil
}

func (s *Server) signDraft(w http.ResponseWriter, r *http.Request, a actor) {
	var input signingRequest
	if !readJSON(w, r, &input) {
		return
	}
	result, err := s.approve(r, a, input)
	if err != nil {
		failed(w, r, err)
		return
	}
	if result.bundle != nil {
		writeRaw(w, http.StatusOK, result.bundle)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "pending", "signatures_received": result.signatures, "minimum_signers": result.required,
	})
}

type approvalResult struct {
	signatures, required int
	bundle               []byte
}

type priorApproval struct {
	principal string
	envelope  sig.Envelope
}

func (s *Server) validApprovals(ctx context.Context, d draft) ([]priorApproval, []string, error) {
	rows, err := s.state.QueryContext(ctx, "SELECT principal,envelope FROM server_approvals WHERE grant_id=? ORDER BY principal", d.id)
	if err != nil {
		return nil, nil, err
	}
	candidates := make([]priorApproval, 0, d.required)
	for rows.Next() {
		var candidate priorApproval
		var raw []byte
		if err := rows.Scan(&candidate.principal, &raw); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if err := canon.Decode(raw, &candidate.envelope); err != nil {
			rows.Close()
			return nil, nil, err
		}
		candidates = append(candidates, candidate)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	approvals := make([]priorApproval, 0, len(candidates))
	var withdrawn []string
	err = s.log.View(ctx, func(view store.Reader) error {
		for _, candidate := range candidates {
			k, err := view.Key(d.org, candidate.envelope.KeyID)
			if err != nil {
				return err
			}
			if k.Revocation != nil {
				withdrawn = append(withdrawn, candidate.principal)
				continue
			}
			approvals = append(approvals, candidate)
		}
		return nil
	})
	return approvals, withdrawn, err
}

func (s *Server) approve(r *http.Request, a actor, input signingRequest) (approvalResult, error) {
	var result approvalResult
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return result, err
	}
	defer unlock()
	d, g, err := s.pending(ctx, a, r.PathValue("grant"))
	if err != nil {
		return result, err
	}
	owner, key, err := s.approvalKey(ctx, a, input.Signature.KeyID)
	if err != nil {
		return result, err
	}
	if g.IssuedAt.Before(key.Entry.AddedAt) {
		return result, store.ErrConflict
	}
	digest := canon.Sum(d.body)
	if key.Entry.Alg == sig.WebAuthn {
		c, err := s.takeCeremony(r, a, signGrant, input.Ceremony, d.id, key.Entry.KeyID)
		if err != nil {
			return result, err
		}
		if c.challenge != sig.PurposeGrant.Challenge(digest) {
			return result, errForbidden
		}
	} else if input.Ceremony != "" {
		return result, errInvalid
	}
	signature, err := s.signatureFor(input, owner, key, sig.PurposeGrant, digest)
	if err != nil {
		return result, err
	}
	previous, withdrawn, err := s.validApprovals(ctx, d)
	if err != nil {
		return result, err
	}
	envelopes := make([]sig.Envelope, 0, len(previous)+1)
	for _, old := range previous {
		if old.principal == a.principal {
			return result, store.ErrConflict
		}
		envelopes = append(envelopes, old.envelope)
	}
	envelopes = append(envelopes, signature)
	result.signatures, result.required = len(envelopes), d.required
	if result.signatures < result.required {
		err := s.saveApproval(ctx, a, d, signature, withdrawn)
		return result, err
	}
	if err := s.audit(ctx, s.state, a, "grant.issue.requested", d.id); err != nil {
		return result, err
	}
	err = s.log.Update(ctx, func(writer store.Writer) error {
		if !s.now().Before(g.NotAfter) {
			return store.ErrConflict
		}
		if _, err := writer.IssueGrant(g, envelopes, s.webPolicy); err != nil {
			return err
		}
		cp, err := s.publish(writer)
		if err != nil {
			return err
		}
		result.bundle, err = privateBundle(writer, d.id, cp)
		return err
	})
	if err != nil {
		return result, err
	}
	s.recordPublication(ctx, a, d.id)
	return result, nil
}

func (s *Server) saveApproval(ctx context.Context, a actor, d draft, signature sig.Envelope, withdrawn []string) error {
	raw, err := canon.Marshal(signature)
	if err != nil {
		return err
	}
	return transact(ctx, s.state, func(tx *sql.Tx) error {
		for _, principal := range withdrawn {
			if _, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=? AND principal=?", d.id, principal); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO server_approvals(grant_id,principal,key_id,envelope) VALUES (?,?,?,?)",
			d.id, a.principal, signature.KeyID, raw); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.sign", d.id)
	})
}

func (s *Server) recordPublication(ctx context.Context, a actor, grantID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE server_drafts SET published=1 WHERE id=?", grantID)
		if err := affected(result, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=?", grantID); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, a, "grant.sign", grantID); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "grant.issue", grantID)
	})
	if err != nil {
		s.logger.Error("publication projection update failed", "request_id", requestID(ctx))
	}
}

func (s *Server) revocationOptions(w http.ResponseWriter, r *http.Request, a actor) {
	var input keySelection
	if !readJSON(w, r, &input) {
		return
	}
	ctx := r.Context()
	d, err := s.getDraft(ctx, r.PathValue("grant"), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	g, err := s.getIssued(ctx, d.id, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	if g.Revocation != nil {
		failed(w, r, store.ErrConflict)
		return
	}
	owner, key, err := s.activeKey(ctx, a, input.KeyID)
	if err != nil {
		failed(w, r, err)
		return
	}
	at := s.now()
	if at.Before(g.Entry.IssuedAt) || at.Before(key.Entry.AddedAt) {
		failed(w, r, store.ErrConflict)
		return
	}
	digest, err := tlog.RevocationDigest(a.org, g.Entry.GrantDigest, at)
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendSignOptions(w, r, a, ceremony{purpose: revokeGrant, grantID: d.id, keyID: key.Entry.KeyID,
		challenge: revocationChallenge(key.Entry.Alg, digest), at: at}, owner)
}

// revocationChallenge is what the options answer. An authenticator signs the
// challenge as it is. The holder of a raw key gets the plain revocation digest
// to compare with their own and signs it for sig.PurposeRevocation.
func revocationChallenge(alg sig.Algorithm, digest canon.Digest) canon.Digest {
	if alg == sig.WebAuthn {
		return sig.PurposeRevocation.Challenge(digest)
	}
	return digest
}

func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request, a actor) {
	var input signingRequest
	if !readJSON(w, r, &input) {
		return
	}
	if err := s.applyRevocation(r, a, input); err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyRevocation(r *http.Request, a actor, input signingRequest) error {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		return err
	}
	defer unlock()
	d, err := s.getDraft(ctx, r.PathValue("grant"), a)
	if err != nil {
		return err
	}
	g, err := s.getIssued(ctx, d.id, a.org)
	if err != nil {
		return err
	}
	if g.Revocation != nil {
		return store.ErrConflict
	}
	owner, key, err := s.activeKey(ctx, a, input.Signature.KeyID)
	if err != nil {
		return err
	}
	c, err := s.takeCeremony(r, a, revokeGrant, input.Ceremony, d.id, key.Entry.KeyID)
	if err != nil {
		return err
	}
	digest, err := tlog.RevocationDigest(a.org, g.Entry.GrantDigest, c.at)
	if err != nil || c.challenge != revocationChallenge(key.Entry.Alg, digest) || c.at.After(s.now()) {
		return errInvalid
	}
	signature, err := s.signatureFor(input, owner, key, sig.PurposeRevocation, digest)
	if err != nil {
		return err
	}
	if signature.Alg == sig.WebAuthn && !publicAssertion(signature) {
		return errInvalid
	}
	entry := tlog.Entry{Type: tlog.GrantRevoke, OrgID: a.org, GrantDigest: g.Entry.GrantDigest,
		RevokedAt: c.at, RevocationSignature: &signature}
	if err := s.audit(ctx, s.state, a, "grant.revoke.requested", d.id); err != nil {
		return err
	}
	err = s.log.Update(ctx, func(writer store.Writer) error {
		if _, err := writer.RevokeGrant(entry, s.webPolicy); err != nil {
			return err
		}
		_, err := s.publish(writer)
		return err
	})
	if err == nil {
		s.auditCommitted(ctx, a, "grant.revoke", d.id)
	}
	return err
}

// Revocation envelopes are public. Authenticate the original bytes in core and
// cap the data that the ceremony can carry in the public leaf.
func publicAssertion(signature sig.Envelope) bool {
	if len(signature.AuthenticatorData) != 37 {
		return false
	}
	var fields map[string]jsontext.Value
	if canon.Decode(signature.ClientDataJSON, &fields) != nil {
		return false
	}
	for name, raw := range fields {
		switch name {
		case "type", "challenge", "origin", "crossOrigin":
		case "other_keys_can_be_added_here":
			// Chromium can add this fixed field to ordinary assertions.
			var value string
			if canon.Decode(raw, &value) != nil || value != "do not compare clientDataJSON against a template. See https://goo.gl/yabPex" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (s *Server) grantRoutes() {
	s.mux.HandleFunc("POST /v1/tester/drafts", s.testerRoute(s.createDraft))
	s.mux.HandleFunc("POST /v1/org/drafts", s.orgRoute(true, s.createDraft))
	s.mux.HandleFunc("GET /v1/org/drafts", s.orgRoute(false, s.pendingDrafts))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}", withoutBody(s.orgRoute(true, s.discardDraft)))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}/approval", withoutBody(s.orgRoute(true, s.withdrawApproval)))
	s.mux.HandleFunc("GET /v1/org/grants", s.orgRoute(false, s.issuedGrants))
	s.mux.HandleFunc("GET /v1/grants/{grant}", s.ownerRoute(false, s.readGrant))
	s.mux.HandleFunc("GET /v1/grants/{grant}/bundle", s.ownerRoute(false, s.readBundle))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign/options", s.orgRoute(true, s.signOptions))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign", s.orgRoute(true, s.signDraft))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke/options", s.orgRoute(true, s.revocationOptions))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke", s.orgRoute(true, s.revokeGrant))
}
