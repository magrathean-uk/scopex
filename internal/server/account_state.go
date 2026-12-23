package server

import (
	"context"
	"database/sql"
	"errors"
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
	errSessionEnded        = refusal{http.StatusUnauthorized, "session_required"}
	errTokenEnded          = refusal{http.StatusUnauthorized, "tester_token_required"}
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
		{"server_presenters", "creator", "TEXT NOT NULL DEFAULT ''"},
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
	// Sessions live through an upgrade. The latest sign-in decides about the
	// administrator role, in the older sessions as well, as saveSession does it.
	_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS server_testers_by_fingerprint ON server_testers(fingerprint);
		CREATE INDEX IF NOT EXISTS server_tokens_by_expiry ON server_tokens(expires);
		UPDATE server_sessions AS s SET admin=0 WHERE admin=1 AND EXISTS (SELECT 1 FROM server_sessions AS n
			WHERE n.org=s.org AND n.principal=s.principal AND n.admin=0 AND (n.created,n.rowid)>(s.created,s.rowid));
		INSERT OR IGNORE INTO server_members(org,principal,label,admin,last_login)
			SELECT org,principal,'',max(admin AND expires>unixepoch()),0 FROM server_sessions GROUP BY org,principal;
		INSERT OR IGNORE INTO server_members(org,principal,label,admin,last_login)
			SELECT org,principal,'',0,0 FROM server_keys`)
	return err
}

// dropIdentityTokens deletes the ID tokens that earlier builds kept. Their
// digest stays in the log. Older page splits can have left copies outside the
// rows, so the file is written anew and then holds none; old backups still do.
// Until that is done an empty value marks the rows, so that a start that was
// interrupted is made up for by the next one.
func (s *Server) dropIdentityTokens(ctx context.Context) error {
	conn, err := s.state.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
		return err
	}
	result, err := conn.ExecContext(ctx, `UPDATE organisations SET evidence=x'' WHERE evidence IS NOT NULL
		AND (SELECT json_extract(CAST(body AS TEXT),'$.method') FROM leaves WHERE idx=register_idx)='oidc-tenant'`)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	// The container image has no folder for temporary files.
	if _, err := conn.ExecContext(ctx, `PRAGMA temp_store=MEMORY; VACUUM`); err != nil {
		return err
	}
	// The write-ahead log can still hold old pages.
	var busy, frames, moved int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &moved); err != nil {
		return err
	}
	if busy != 0 {
		return errors.New("another program reads the database")
	}
	_, err = conn.ExecContext(ctx, `UPDATE organisations SET evidence=NULL WHERE evidence=x''`)
	return err
}
