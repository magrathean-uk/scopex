package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/store"
)

// memberSchema lists the people who signed in for an organisation. The label is
// their address at the provider: private, for their own administrators.
const memberSchema = `
CREATE TABLE IF NOT EXISTS server_members (
	seq INTEGER PRIMARY KEY,
	org TEXT NOT NULL,
	principal TEXT NOT NULL,
	label TEXT NOT NULL,
	admin INTEGER NOT NULL CHECK(admin IN (0, 1)),
	last_login INTEGER NOT NULL,
	blocked INTEGER NOT NULL DEFAULT 0 CHECK(blocked IN (0, 1)),
	UNIQUE(org, principal)
) STRICT;`

type memberKey struct {
	KeyID   string `json:"key_id"`
	Revoked bool   `json:"revoked"`
}

type member struct {
	Principal  string      `json:"principal"`
	Account    string      `json:"account,omitempty"`
	Admin      bool        `json:"idp_admin"`
	LastSignIn time.Time   `json:"last_sign_in,omitzero"`
	Sessions   int         `json:"sessions"`
	Blocked    bool        `json:"blocked"`
	Keys       []memberKey `json:"keys"`
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.admin {
		failed(w, r, errAdminRole)
		return
	}
	q, err := query(r, "cursor", "limit")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	rows, err := s.state.QueryContext(ctx, `SELECT seq,principal,label,admin,last_login,blocked,
		(SELECT count(*) FROM server_sessions AS x WHERE x.org=m.org AND x.principal=m.principal AND x.expires>?),
		(SELECT COALESCE(group_concat(k.id,' '),'') FROM server_keys AS k WHERE k.org=m.org AND k.principal=m.principal)
		FROM server_members AS m WHERE org=? AND seq>? ORDER BY seq LIMIT ?`, s.now().Unix(), a.org, cursor, limit+1)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer rows.Close()
	members := make([]member, 0, limit)
	keys := make([]string, 0, limit)
	more := false
	for rows.Next() {
		if len(members) == int(limit) {
			more = true
			break
		}
		var m member
		var seq, lastLogin int64
		var admin, blocked int
		var ids string
		if err := rows.Scan(&seq, &m.Principal, &m.Account, &admin, &lastLogin, &blocked, &m.Sessions, &ids); err != nil {
			failed(w, r, err)
			return
		}
		m.Admin, m.Blocked = admin == 1, blocked == 1
		if lastLogin != 0 {
			m.LastSignIn = time.Unix(lastLogin, 0).UTC()
		}
		members, keys, cursor = append(members, m), append(keys, ids), seq
	}
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	rows.Close()
	err = s.log.View(ctx, func(reader store.Reader) error {
		for i := range members {
			members[i].Keys = []memberKey{}
			for _, id := range strings.Fields(keys[i]) {
				key, err := reader.Key(a.org, id)
				if errors.Is(err, store.ErrNotFound) {
					continue // Staged but never published.
				}
				if err != nil {
					return err
				}
				members[i].Keys = append(members[i].Keys, memberKey{id, key.Revocation != nil})
			}
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members, "next_cursor": cursor, "has_more": more})
}

// blockMember ends all sessions of a member, refuses new ones and takes back
// their pending approvals and open invitations. New keys need a session, so the
// member cannot enrol one either. Keys already enrolled have to be revoked apart
// from this.
func (s *Server) blockMember(w http.ResponseWriter, r *http.Request, a actor) {
	principal := r.PathValue("principal")
	if !a.admin {
		failed(w, r, errAdminRole)
		return
	}
	if principal == a.principal {
		failed(w, r, store.ErrConflict)
		return
	}
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE server_members SET blocked=1 WHERE org=? AND principal=?`, a.org, principal)
		if err := affected(result, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE org=? AND principal=?`, a.org, principal); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_policy_requests WHERE org=? AND requested_by=?`, a.org, principal); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_invitations WHERE org=? AND created_by=?`, a.org, principal); err != nil {
			return err
		}
		// A signature given before the block must not complete a grant after it.
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_approvals WHERE principal=?
			AND grant_id IN (SELECT id FROM server_drafts WHERE org=? AND published=0)`, principal, a.org); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "member.block", principal)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) unblockMember(w http.ResponseWriter, r *http.Request, a actor) {
	principal := r.PathValue("principal")
	if !a.admin {
		failed(w, r, errAdminRole)
		return
	}
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE server_members SET blocked=0 WHERE org=? AND principal=? AND blocked=1`, a.org, principal)
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "member.unblock", principal)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) endOwnSessions(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_sessions WHERE org=? AND principal=?`, a.org, a.principal); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "session.end-all", a.org)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	secureCookie(w, sessionCookie, "", -1)
	w.WriteHeader(http.StatusNoContent)
}
