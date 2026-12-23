package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/store"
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
	// recentSignInAge is how old a session may be for a change that would
	// outlive a stolen one.
	recentSignInAge = 15 * time.Minute
)

// Sessions are stored by the SHA-256 of their cookie secret so an organisation
// can still revoke after a deploy; the secret itself is never stored.
func (s *Server) loadSession(ctx context.Context, key authz.Hash) (session, bool, error) {
	var x session
	var admin int
	var stored []byte
	var created int64
	err := s.state.QueryRowContext(ctx, `SELECT digest,org,principal,admin,csrf,created FROM server_sessions
		WHERE digest=? AND expires>?`, key[:], s.now().Unix()).Scan(&stored, &x.org, &x.principal, &admin, &x.csrf, &created)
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
	x.created = time.Unix(created, 0).UTC()
	return x, true, nil
}

// lockChange takes s.writes for a change that r asks for, and checks again that
// the caller's session or token is live and has the same role. A request is
// authenticated when its headers arrive; its body and the lock can come much
// later. What ends access holds the same lock, so a change that was under way
// cannot finish after it. Every organisation and tester route that changes
// stored state starts here, and calls unlock when it is done.
func (s *Server) lockChange(r *http.Request, a actor) (unlock func(), err error) {
	s.writes.Lock()
	if a.tester != "" {
		err = s.liveToken(r, a)
	} else {
		var x session
		var ok bool
		x, _, ok, err = s.currentSession(r)
		if err == nil && (!ok || x.actor != a) {
			err = errSessionEnded
		}
	}
	if err != nil {
		s.writes.Unlock()
		return nil, err
	}
	return s.writes.Unlock, nil
}

func (s *Server) liveToken(r *http.Request, a actor) error {
	digest := authz.Digest(bearerToken(r))
	var one int
	err := s.state.QueryRowContext(r.Context(), `SELECT 1 FROM server_tokens WHERE digest=? AND tester=? AND expires>?`,
		digest[:], a.tester, s.now().Unix()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errTokenEnded
	}
	return err
}

// recentSignIn refuses a request whose session is gone or began more than 15
// minutes ago.
func (s *Server) recentSignIn(r *http.Request) error {
	x, _, ok, err := s.currentSession(r)
	switch {
	case err != nil:
		return err
	case !ok:
		return errSessionEnded
	case s.now().Sub(x.created) > recentSignInAge:
		return errSignInAgain
	}
	return nil
}

// saveSession records the member and the sign-in with the new session. It
// refuses a blocked member. A member who comes back without the administrator
// role loses it in older sessions too, and with it an open policy request.
func (s *Server) saveSession(ctx context.Context, key authz.Hash, x session, label string, replaced *authz.Hash) error {
	now := s.now()
	admin := 0
	if x.admin {
		admin = 1
	}
	s.writes.Lock()
	defer s.writes.Unlock()
	return transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO server_members(org,principal,label,admin,last_login) VALUES (?,?,?,?,?)
			ON CONFLICT(org,principal) DO UPDATE SET label=excluded.label,admin=excluded.admin,last_login=excluded.last_login
			WHERE blocked=0`, x.org, x.principal, label, admin, now.Unix())
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errBlocked
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE expires<=?`, now.Unix()); err != nil {
			return err
		}
		if replaced != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest=?`, replaced[:]); err != nil {
				return err
			}
		}
		if !x.admin {
			if _, err := tx.ExecContext(ctx, `UPDATE server_sessions SET admin=0 WHERE org=? AND principal=?`, x.org, x.principal); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_policy_requests WHERE org=? AND requested_by=?`, x.org, x.principal); err != nil {
				return err
			}
		}
		// Keep the newest sessions for one principal; the oldest sign out.
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest IN (
			SELECT digest FROM server_sessions WHERE org=? AND principal=?
			ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?)`, x.org, x.principal, maxSessionsPerPrincipal-1); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_sessions(digest,org,principal,admin,csrf,created,expires)
			VALUES (?,?,?,?,?,?,?)`, key[:], x.org, x.principal, admin, x.csrf, now.Unix(), now.Add(sessionTTL).Unix()); err != nil {
			return err
		}
		return s.audit(ctx, tx, x.actor, "session.login", x.org)
	})
}

func (s *Server) deleteSession(ctx context.Context, key authz.Hash) error {
	_, err := s.state.ExecContext(ctx, `DELETE FROM server_sessions WHERE digest=?`, key[:])
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}
