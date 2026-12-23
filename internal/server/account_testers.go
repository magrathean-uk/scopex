package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
)

type testerToken struct {
	ID        string    `json:"token_id"`
	CreatedAt string    `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	LastUsed  string    `json:"last_used_at,omitempty"` // a UTC day
	Current   bool      `json:"current"`
}

// noteTokenUse keeps the day of a token's last use, so that a tester can spot
// one that somebody else holds. A failure must not stop the request.
func (s *Server) noteTokenUse(ctx context.Context, digest authz.Hash, last string) {
	today := s.now().Format(time.DateOnly)
	if today == last {
		return
	}
	if _, err := s.state.ExecContext(ctx, `UPDATE server_tokens SET last_used=? WHERE digest=?`, today, digest[:]); err != nil {
		s.logFailure(ctx, "token use not recorded", err)
	}
}

func (s *Server) listTesterTokens(w http.ResponseWriter, r *http.Request, a actor) {
	current := authz.Digest(bearerToken(r))
	rows, err := s.state.QueryContext(r.Context(), `SELECT id,created_at,expires,last_used,digest=? FROM server_tokens
		WHERE tester=? AND expires>? ORDER BY rowid`, current[:], a.tester, s.now().Unix())
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	tokens := make([]testerToken, 0)
	for rows.Next() {
		var token testerToken
		var expires int64
		if err := rows.Scan(&token.ID, &token.CreatedAt, &expires, &token.LastUsed, &token.Current); err != nil {
			failed(w, r, err)
			return
		}
		token.ExpiresAt = time.Unix(expires, 0).UTC()
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

// revokeOtherTokens leaves the tester only the token that made the request.
func (s *Server) revokeOtherTokens(w http.ResponseWriter, r *http.Request, a actor) {
	current := authz.Digest(bearerToken(r))
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM server_tokens WHERE tester=? AND digest<>?`, a.tester, current[:])
		if err != nil {
			return err
		}
		// Without a change there is nothing to record, or the audit could be filled.
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return s.audit(ctx, tx, a, "tester.token.revoke-others", a.tester)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// requireManager admits administrators and members who can sign.
func (s *Server) requireManager(ctx context.Context, a actor) error {
	if a.admin {
		return nil
	}
	return s.requireSigner(ctx, a)
}

type allowedTester struct {
	Fingerprint []byte `json:"fingerprint"`
	Name        string `json:"name,omitempty"` // the tester's own words
	CreatedAt   string `json:"created_at"`
	By          string `json:"by,omitempty"`
}

func (s *Server) listAllowedTesters(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	if err := s.requireManager(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	// Only an account that proved the key gives the entry its name.
	rows, err := s.state.QueryContext(ctx, `SELECT t.fingerprint,t.created_at,COALESCE(NULLIF(m.label,''),t.created_by),
		COALESCE((SELECT x.name FROM server_testers AS x WHERE x.fingerprint=t.fingerprint ORDER BY x.rowid DESC LIMIT 1),'')
		FROM server_tester_allows AS t LEFT JOIN server_members AS m ON m.org=t.org AND m.principal=t.created_by
		WHERE t.org=? ORDER BY t.created_at,t.fingerprint`, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	testers := make([]allowedTester, 0)
	for rows.Next() {
		var x allowedTester
		if err := rows.Scan(&x.Fingerprint, &x.CreatedAt, &x.By, &x.Name); err != nil {
			failed(w, r, err)
			return
		}
		testers = append(testers, x)
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"testers": testers})
}

type openInvitation struct {
	ID        string    `json:"invitation_id"`
	ExpiresAt time.Time `json:"expires_at"`
	By        string    `json:"by,omitempty"`
}

func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	if err := s.requireManager(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	rows, err := s.state.QueryContext(ctx, `SELECT i.digest,i.expires,COALESCE(NULLIF(m.label,''),i.created_by)
		FROM server_invitations AS i LEFT JOIN server_members AS m ON m.org=i.org AND m.principal=i.created_by
		WHERE i.org=? AND i.expires>? ORDER BY i.expires,i.digest`, a.org, s.now().Unix())
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	invitations := make([]openInvitation, 0)
	for rows.Next() {
		var x openInvitation
		var digest []byte
		var expires int64
		if err := rows.Scan(&digest, &expires, &x.By); err != nil {
			failed(w, r, err)
			return
		}
		x.ID, x.ExpiresAt = invitationID(authz.Hash(digest)), time.Unix(expires, 0).UTC()
		invitations = append(invitations, x)
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invitations": invitations})
}

func (s *Server) cancelInvitation(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("id")
	prefix, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(prefix) != invitationIDSize {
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
	if err := s.requireManager(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM server_invitations WHERE org=? AND substr(digest,1,?)=?`,
			a.org, invitationIDSize, prefix)
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "tester.invitation.cancel", id)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
