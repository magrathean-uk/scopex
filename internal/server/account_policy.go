package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// policyConfirmTTL is how long a lower number of signers waits for a second
// administrator.
const policyConfirmTTL = 24 * time.Hour

// policySchema holds the open request of each organisation to lower its number
// of signers.
const policySchema = `
CREATE TABLE IF NOT EXISTS server_policy_requests (
	org TEXT PRIMARY KEY,
	signers INTEGER NOT NULL CHECK(signers IN (1, 2)),
	requested_by TEXT NOT NULL,
	requested INTEGER NOT NULL,
	expires INTEGER NOT NULL
) STRICT;`

type policyRequest struct {
	Signers     int       `json:"minimum_signers"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	ExpiresAt   time.Time `json:"expires_at"`

	principal string
}

type policyChange struct {
	Signers     int       `json:"minimum_signers"`
	At          time.Time `json:"at"`
	By          string    `json:"by"`
	ConfirmedBy string    `json:"confirmed_by,omitempty"`
}

// openPolicyRequest returns nil when no request is open.
func (s *Server) openPolicyRequest(ctx context.Context, org string) (*policyRequest, error) {
	var p policyRequest
	var requested, expires int64
	err := s.state.QueryRowContext(ctx, `SELECT p.signers,p.requested_by,p.requested,p.expires,COALESCE(NULLIF(m.label,''),p.requested_by)
		FROM server_policy_requests AS p LEFT JOIN server_members AS m ON m.org=p.org AND m.principal=p.requested_by
		WHERE p.org=? AND p.expires>?`, org, s.now().Unix()).Scan(&p.Signers, &p.principal, &requested, &expires, &p.RequestedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.RequestedAt, p.ExpiresAt = time.Unix(requested, 0).UTC(), time.Unix(expires, 0).UTC()
	return &p, nil
}

// policyDetails shows every member the rule and who changed it, so that a
// change cannot pass unnoticed.
func (s *Server) policyDetails(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	required, err := s.minimumSigners(ctx, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	pending, err := s.openPolicyRequest(ctx, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	last := &policyChange{}
	var changed int64
	err = s.state.QueryRowContext(ctx, `SELECT p.signers,p.changed,COALESCE(NULLIF(b.label,''),p.changed_by),COALESCE(NULLIF(c.label,''),p.confirmed_by)
		FROM server_policies AS p LEFT JOIN server_members AS b ON b.org=p.org AND b.principal=p.changed_by
		LEFT JOIN server_members AS c ON c.org=p.org AND c.principal=p.confirmed_by
		WHERE p.org=? AND p.changed>0`, a.org).Scan(&last.Signers, &changed, &last.By, &last.ConfirmedBy)
	if errors.Is(err, sql.ErrNoRows) {
		last = nil
	} else if err != nil {
		failed(w, r, err)
		return
	} else {
		last.At = time.Unix(changed, 0).UTC()
	}
	writeJSON(w, http.StatusOK, map[string]any{"minimum_signers": required, "pending": pending, "last_change": last})
}

// setPolicy raises the number of signers at once. Lowering it needs a second
// administrator who can sign, or one person could switch the rule off, issue a
// grant alone and switch it on again.
func (s *Server) setPolicy(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.admin {
		failed(w, r, errForbidden)
		return
	}
	var input struct {
		Signers int `json:"minimum_signers"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.Signers != 1 && input.Signers != 2 {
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
	if err := s.recentSignIn(r); err != nil {
		failed(w, r, err)
		return
	}
	current, err := s.minimumSigners(ctx, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	pending, err := s.openPolicyRequest(ctx, a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	by, confirmedBy := a.principal, ""
	if input.Signers < current {
		if pending == nil {
			pending, err = s.requestPolicy(ctx, a, input.Signers)
			if err != nil {
				failed(w, r, err)
				return
			}
		}
		if pending.principal == a.principal {
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status": "pending", "minimum_signers": current, "pending": pending,
			})
			return
		}
		if err := s.requireSigner(ctx, a); err != nil {
			if errors.Is(err, errForbidden) {
				err = errSignerKey
			}
			failed(w, r, err)
			return
		}
		by, confirmedBy = pending.principal, a.principal
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_policy_requests WHERE org=?`, a.org); err != nil {
			return err
		}
		if input.Signers == current {
			if pending == nil {
				return nil
			}
			return s.audit(ctx, tx, a, "org.policy.withdraw", strconv.Itoa(pending.Signers))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_policies(org,signers,changed,changed_by,confirmed_by) VALUES (?,?,?,?,?)
			ON CONFLICT(org) DO UPDATE SET signers=excluded.signers,changed=excluded.changed,
			changed_by=excluded.changed_by,confirmed_by=excluded.confirmed_by`,
			a.org, input.Signers, s.now().Unix(), by, confirmedBy); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE server_drafts SET signers=2
			WHERE org=? AND published=0 AND signers=1 AND ?=2`, a.org, input.Signers); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "org.policy", strconv.Itoa(input.Signers))
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// requestPolicy stores the wish of the first administrator. The caller holds
// s.writes.
func (s *Server) requestPolicy(ctx context.Context, a actor, signers int) (*policyRequest, error) {
	now := s.now()
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO server_policy_requests(org,signers,requested_by,requested,expires)
			VALUES (?,?,?,?,?)`, a.org, signers, a.principal, now.Unix(), now.Add(policyConfirmTTL).Unix()); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "org.policy.request", strconv.Itoa(signers))
	})
	if err != nil {
		return nil, err
	}
	pending, err := s.openPolicyRequest(ctx, a.org)
	if err == nil && pending == nil {
		err = errors.New("the stored policy request cannot be read")
	}
	return pending, err
}
