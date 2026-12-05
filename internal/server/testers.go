package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
)

const (
	draftLifetime      = 14 * 24 * time.Hour
	invitationTTL      = 7 * 24 * time.Hour
	maxDraftsPerTester = 20
	maxDraftsPerOrg    = 200
	maxInvitationsOrg  = 100
	maxAllowedTesters  = 1000
	signupsPerHour     = 10
	testerAccessSchema = `
CREATE TABLE IF NOT EXISTS server_tester_allows (
	org TEXT NOT NULL,
	fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
	created_at TEXT NOT NULL,
	PRIMARY KEY(org, fingerprint)
) STRICT;
CREATE TABLE IF NOT EXISTS server_invitations (
	digest BLOB PRIMARY KEY CHECK(length(digest) = 32),
	org TEXT NOT NULL,
	expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_invitations_by_org ON server_invitations(org, expires);`
)

var errQuota = errors.New("quota exceeded")

// migrateDrafts adds the creation time used for the 14 day draft expiry.
func migrateDrafts(ctx context.Context, tx *sql.Tx) error {
	var present int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('server_drafts') WHERE name='created'`).Scan(&present); err != nil {
		return err
	}
	if present == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE server_drafts ADD COLUMN created INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE server_drafts SET created=CAST(strftime('%s','now') AS INTEGER)`); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS server_drafts_by_tester ON server_drafts(tester, published, created)`)
	return err
}

// sweepDrafts deletes unpublished drafts older than 14 days or past their
// window, with their partial approvals, and expired invitations.
func (s *Server) sweepDrafts(ctx context.Context, tx *sql.Tx) error {
	now := s.now()
	cutoff := now.Add(-draftLifetime).Unix()
	stale := `SELECT id FROM server_drafts WHERE published=0 AND (created<? OR expires<?)`
	for _, statement := range []string{
		`DELETE FROM server_approvals WHERE grant_id IN (` + stale + `)`,
		`DELETE FROM server_presenters WHERE grant_id IN (` + stale + `)`,
		`DELETE FROM server_drafts WHERE id IN (` + stale + `)`,
	} {
		if _, err := tx.ExecContext(ctx, statement, cutoff, now.Unix()); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM server_invitations WHERE expires<=?`, now.Unix())
	return err
}

func testerFingerprint(public []byte) (canon.Digest, error) {
	return sig.KeyFingerprint(sig.Ed25519, public)
}

// testerAllowed reports whether org has allowed the tester's key.
func (s *Server) testerAllowed(ctx context.Context, org string, public []byte) error {
	fingerprint, err := testerFingerprint(public)
	if err != nil {
		return errForbidden
	}
	var one int
	err = s.state.QueryRowContext(ctx, `SELECT 1 FROM server_tester_allows WHERE org=? AND fingerprint=?`,
		org, fingerprint[:]).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errForbidden
	}
	return err
}

// requireSigner admits organisation members who have enrolled a signing key.
func (s *Server) requireSigner(ctx context.Context, a actor) error {
	var one int
	err := s.state.QueryRowContext(ctx, `SELECT 1 FROM server_keys WHERE org=? AND principal=? LIMIT 1`,
		a.org, a.principal).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errForbidden
	}
	return err
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	if err := s.requireSigner(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	code := authz.Token()
	digest := authz.Digest(code)
	expires := s.now().Add(invitationTTL).Truncate(time.Second)
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := s.sweepDrafts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO server_invitations(digest,org,expires)
			SELECT ?,?,? WHERE (SELECT count(*) FROM server_invitations WHERE org=?)<?`,
			digest[:], a.org, expires.Unix(), a.org, maxInvitationsOrg)
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errQuota
			}
			return err
		}
		return s.audit(ctx, tx, a, "tester.invitation.create", encodeURL(digest[:8]))
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"invitation_code": code, "expires_at": expires})
}

func (s *Server) allowTester(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		Fingerprint []byte `json:"fingerprint"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if len(input.Fingerprint) != len(canon.Digest{}) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	if err := s.requireSigner(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		return s.insertAllow(ctx, tx, a, a.org, input.Fingerprint)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) insertAllow(ctx context.Context, tx *sql.Tx, a actor, org string, fingerprint []byte) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO server_tester_allows(org,fingerprint,created_at)
		SELECT ?,?,? WHERE (SELECT count(*) FROM server_tester_allows WHERE org=?)<?
		ON CONFLICT(org,fingerprint) DO NOTHING`,
		org, fingerprint, s.now().Format(timeFormat), org, maxAllowedTesters)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM server_tester_allows WHERE org=? AND fingerprint=?`, org, fingerprint).Scan(&one); err != nil {
			return errQuota
		}
	}
	a.org = org
	return s.audit(ctx, tx, a, "tester.allow", encodeURL(fingerprint))
}

func (s *Server) disallowTester(w http.ResponseWriter, r *http.Request, a actor) {
	fingerprint, ok := pathDigest(r.PathValue("fingerprint"))
	if !ok {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	if err := s.requireSigner(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM server_tester_allows WHERE org=? AND fingerprint=?`, a.org, fingerprint[:])
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "tester.disallow", encodeURL(fingerprint[:]))
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// redeemInvitation consumes a code once and allows the tester's key.
func (s *Server) redeemInvitation(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		Code string `json:"invitation_code"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if !authz.ValidToken(input.Code) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	tester, err := s.tester(ctx, a.tester)
	if err != nil {
		failed(w, r, err)
		return
	}
	fingerprint, err := testerFingerprint(tester.PublicKey)
	if err != nil {
		failed(w, r, err)
		return
	}
	digest := authz.Digest(input.Code)
	var org string
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `DELETE FROM server_invitations WHERE digest=? AND expires>? RETURNING org`,
			digest[:], s.now().Unix()).Scan(&org)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.insertAllow(ctx, tx, a, org, fingerprint[:])
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"org_id": org})
}
