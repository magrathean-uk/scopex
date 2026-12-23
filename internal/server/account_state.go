package server

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/magrathean-uk/scopex/internal/authz"
)

// accountState holds the short-lived state of sign-up and registration. It does
// not survive a restart.
type accountState struct {
	signupNonces  *authz.Expiring[struct{}]
	registrations *authz.Expiring[heldRegistration]
}

func newAccountState() *accountState {
	return &accountState{
		signupNonces:  authz.NewExpiring[struct{}](8192),
		registrations: authz.NewExpiring[heldRegistration](4096),
	}
}

// refusal is an expected refusal with an error code of its own.
type refusal struct {
	status int
	code   string
}

func (e refusal) Error() string { return e.code }

var (
	errSignInAgain         = refusal{http.StatusForbidden, "recent_sign_in_required"}
	errBlocked             = refusal{http.StatusForbidden, "account_blocked"}
	errSignerKey           = refusal{http.StatusForbidden, "signer_key_required"}
	errRegistrationAdmin   = refusal{http.StatusForbidden, "registration_requires_admin"}
	errRegistrationExpired = refusal{http.StatusUnauthorized, "registration_expired"}
	errKeyProof            = refusal{http.StatusBadRequest, "key_proof_invalid"}
)

// migrateAccounts adds the columns that a database from an earlier build lacks,
// and lists the members it already knows.
func migrateAccounts(ctx context.Context, tx *sql.Tx) error {
	for _, column := range []struct{ table, name, definition string }{
		// Accounts from before sign-up asked for a proof of the key have
		// proved nothing. The default ends their tokens, and an empty
		// fingerprint keeps their names off the list of allowed testers.
		{"server_tokens", "expires", "INTEGER NOT NULL DEFAULT 0"},
		{"server_tokens", "last_used", "TEXT NOT NULL DEFAULT ''"},
		{"server_testers", "fingerprint", "BLOB"},
		{"server_tester_allows", "created_by", "TEXT NOT NULL DEFAULT ''"},
		{"server_invitations", "created_by", "TEXT NOT NULL DEFAULT ''"},
		{"server_policies", "changed", "INTEGER NOT NULL DEFAULT 0"},
		{"server_policies", "changed_by", "TEXT NOT NULL DEFAULT ''"},
		{"server_policies", "confirmed_by", "TEXT NOT NULL DEFAULT ''"},
	} {
		var present int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name=?`,
			column.table, column.name).Scan(&present); err != nil {
			return err
		}
		if present != 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+column.table+` ADD COLUMN `+column.name+` `+column.definition); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS server_testers_by_fingerprint ON server_testers(fingerprint);
		CREATE INDEX IF NOT EXISTS server_tokens_by_expiry ON server_tokens(expires);
		INSERT OR IGNORE INTO server_members(org,principal,label,admin,last_login)
			SELECT org,principal,'',0,0 FROM server_keys UNION SELECT org,principal,'',0,0 FROM server_sessions`)
	return err
}

// dropIdentityTokens deletes the ID tokens that earlier builds kept. Their
// digest stays in the log. The deleted pages are overwritten, so the database
// file holds no copy; old backups still do.
func (s *Server) dropIdentityTokens(ctx context.Context) error {
	conn, err := s.state.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE organisations SET evidence=NULL WHERE evidence IS NOT NULL
		AND (SELECT json_extract(CAST(body AS TEXT),'$.method') FROM leaves WHERE idx=register_idx)='oidc-tenant'`)
	return err
}
