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
	// Testers stop here, so that they cannot fill the organisation's queue.
	maxDraftsByTesters = 150
	maxInvitationsOrg  = 100
	maxAllowedTesters  = 1000
	signupsPerHour     = 10
	invitationIDSize   = 8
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
	_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS server_drafts_by_tester ON server_drafts(tester, published, created);
		CREATE INDEX IF NOT EXISTS server_drafts_open ON server_drafts(created, expires) WHERE published=0`)
	return err
}

// sweepDrafts deletes unpublished drafts older than 14 days or past their
// window, with their partial approvals, and expired invitations. It first marks
// the grants that are in the log as published, so it never deletes one of them.
// The caller holds s.writes.
func (s *Server) sweepDrafts(ctx context.Context, tx *sql.Tx) error {
	if err := s.markIssued(ctx, tx); err != nil {
		return err
	}
	now := s.now()
	if err := deleteDrafts(ctx, tx, `SELECT id FROM server_drafts WHERE published=0 AND (created<? OR expires<?)`,
		now.Add(-draftLifetime).Unix(), now.Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM server_invitations WHERE expires<=?`, now.Unix())
	return err
}

// markIssued reconciles the drafts whose grant is in the log's own table, which
// is in the same database file. Its first statement takes the write lock.
func (s *Server) markIssued(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `UPDATE server_drafts SET published=1 WHERE published=0
		AND EXISTS (SELECT 1 FROM grants WHERE grants.id=server_drafts.id) RETURNING id,org`)
	if err != nil {
		return err
	}
	var issued []draft
	for rows.Next() {
		var d draft
		if err := rows.Scan(&d.id, &d.org); err != nil {
			rows.Close()
			return err
		}
		issued = append(issued, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range issued {
		if err := s.reconciled(ctx, tx, d.id, d.org); err != nil {
			return err
		}
	}
	return nil
}

// deleteDrafts deletes the drafts whose IDs the query selects, with their
// approvals and presenter tokens.
func deleteDrafts(ctx context.Context, tx *sql.Tx, ids string, args ...any) error {
	for _, statement := range []string{
		`DELETE FROM server_approvals WHERE grant_id IN (` + ids + `)`,
		`DELETE FROM server_presenters WHERE grant_id IN (` + ids + `)`,
		`DELETE FROM server_drafts WHERE id IN (` + ids + `)`,
	} {
		if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
			return err
		}
	}
	return nil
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

// requireSigner admits organisation members with at least one enrolled key that
// the log holds as published and not revoked.
func (s *Server) requireSigner(ctx context.Context, a actor) error {
	rows, err := s.state.QueryContext(ctx, `SELECT id FROM server_keys WHERE org=? AND principal=?`, a.org, a.principal)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return s.log.View(ctx, func(reader store.Reader) error {
		for _, id := range ids {
			key, err := reader.Key(a.org, id)
			if errors.Is(err, store.ErrNotFound) {
				continue // Staged but never published.
			}
			if err != nil {
				return err
			}
			if key.Revocation == nil {
				return nil
			}
		}
		return errForbidden
	})
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request, a actor) {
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
	code := authz.Token()
	digest := authz.Digest(code)
	expires := s.now().Add(invitationTTL).Truncate(time.Second)
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if err := s.sweepDrafts(ctx, tx); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO server_invitations(digest,org,expires,created_by)
			SELECT ?,?,?,? WHERE (SELECT count(*) FROM server_invitations WHERE org=?)<?`,
			digest[:], a.org, expires.Unix(), a.principal, a.org, maxInvitationsOrg)
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errQuota
			}
			return err
		}
		return s.audit(ctx, tx, a, "tester.invitation.create", invitationID(digest))
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"invitation_id": invitationID(digest), "invitation_code": code, "expires_at": expires,
	})
}

// invitationID names an invitation without giving away its code.
func invitationID(digest authz.Hash) string { return encodeURL(digest[:invitationIDSize]) }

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
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		return s.insertAllow(ctx, tx, a, a.org, a.principal, input.Fingerprint)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// insertAllow records by, the member who let the tester in.
func (s *Server) insertAllow(ctx context.Context, tx *sql.Tx, a actor, org, by string, fingerprint []byte) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO server_tester_allows(org,fingerprint,created_at,created_by)
		SELECT ?,?,?,? WHERE (SELECT count(*) FROM server_tester_allows WHERE org=?)<?
		ON CONFLICT(org,fingerprint) DO NOTHING`,
		org, fingerprint, s.now().Format(timeFormat), by, org, maxAllowedTesters)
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

// disallowTester removes a key from the allow-list and deletes the drafts for
// that key which the organisation has not issued.
func (s *Server) disallowTester(w http.ResponseWriter, r *http.Request, a actor) {
	fingerprint, ok := pathDigest(r.PathValue("fingerprint"))
	if !ok {
		failed(w, r, errInvalid)
		return
	}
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
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM server_tester_allows WHERE org=? AND fingerprint=?`, a.org, fingerprint[:])
		if err := affected(result, err); err != nil {
			return err
		}
		if err := s.discardByKey(ctx, tx, a, fingerprint); err != nil {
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

// discardByKey deletes the organisation's unissued drafts for one tester key.
func (s *Server) discardByKey(ctx context.Context, tx *sql.Tx, a actor, fingerprint canon.Digest) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.id,t.public_key FROM server_drafts AS d
		JOIN server_testers AS t ON t.id=d.tester WHERE d.org=? AND d.published=0
		AND NOT EXISTS (SELECT 1 FROM grants WHERE grants.id=d.id)`, a.org)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		var public []byte
		if err := rows.Scan(&id, &public); err != nil {
			rows.Close()
			return err
		}
		if of, err := testerFingerprint(public); err == nil && of == fingerprint {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := deleteDrafts(ctx, tx, `SELECT ?`, id); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, a, "grant.draft.discard", id); err != nil {
			return err
		}
	}
	return nil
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
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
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
	var org, by string
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `DELETE FROM server_invitations WHERE digest=? AND expires>? RETURNING org,created_by`,
			digest[:], s.now().Unix()).Scan(&org, &by)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		// The request ID links this row to the tester's key in the next one.
		if err := s.audit(ctx, tx, actor{org: org, tester: a.tester}, "tester.invitation.redeem", invitationID(digest)); err != nil {
			return err
		}
		return s.insertAllow(ctx, tx, a, org, by, fingerprint[:])
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"org_id": org})
}
