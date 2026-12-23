package server

import (
	"context"
	"database/sql"
	"errors"

	"github.com/magrathean-uk/scopex/internal/authz"
)

const (
	sessionSchema = `
CREATE TABLE IF NOT EXISTS server_sessions (
	digest BLOB PRIMARY KEY CHECK(length(digest) = 32),
	org TEXT NOT NULL,
	principal TEXT NOT NULL,
	admin INTEGER NOT NULL CHECK(admin IN (0, 1)),
	csrf TEXT NOT NULL,
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_sessions_by_principal ON server_sessions(org, principal, created);
CREATE INDEX IF NOT EXISTS server_sessions_by_expiry ON server_sessions(expires);`
	maxSessionsPerPrincipal = 32
)

// Sessions are stored by the SHA-256 of their cookie secret so an organisation
// can still revoke after a deploy; the secret itself is never stored.
func (s *Server) loadSession(ctx context.Context, key authz.Hash) (session, bool, error) {
	var x session
	var admin int
	var stored []byte
	err := s.state.QueryRowContext(ctx, `SELECT digest,org,principal,admin,csrf FROM server_sessions
		WHERE digest=? AND expires>?`, key[:], s.now().Unix()).Scan(&stored, &x.org, &x.principal, &admin, &x.csrf)
	if errors.Is(err, sql.ErrNoRows) {
		return session{}, false, nil
	}
	if err != nil {
		return session{}, false, err
	}
	if !authz.Equal(stored, key[:]) {
		return session{}, false, nil
	}
	x.admin = admin == 1
	return x, true, nil
}

func (s *Server) saveSession(ctx context.Context, key authz.Hash, x session, replaced *authz.Hash) error {
	now := s.now()
	admin := 0
	if x.admin {
		admin = 1
	}
	return transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE expires<=?`, now.Unix()); err != nil {
			return err
		}
		if replaced != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest=?`, replaced[:]); err != nil {
				return err
			}
		}
		// Keep the newest sessions for one principal; the oldest sign out.
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest IN (
			SELECT digest FROM server_sessions WHERE org=? AND principal=?
			ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?)`, x.org, x.principal, maxSessionsPerPrincipal-1); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO server_sessions(digest,org,principal,admin,csrf,created,expires)
			VALUES (?,?,?,?,?,?,?)`, key[:], x.org, x.principal, admin, x.csrf, now.Unix(), now.Add(sessionTTL).Unix())
		return err
	})
}

func (s *Server) deleteSession(ctx context.Context, key authz.Hash) error {
	_, err := s.state.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest=?`, key[:])
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}
