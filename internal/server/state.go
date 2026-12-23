package server

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
)

const schema = `
CREATE TABLE IF NOT EXISTS server_testers (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	public_key BLOB NOT NULL CHECK(length(public_key) = 32)
) STRICT;
CREATE INDEX IF NOT EXISTS server_testers_by_key ON server_testers(public_key);
CREATE TABLE IF NOT EXISTS server_tokens (
	id TEXT PRIMARY KEY,
	tester TEXT NOT NULL REFERENCES server_testers(id),
	digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
	created_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_tokens_by_tester ON server_tokens(tester);
CREATE TABLE IF NOT EXISTS server_keys (
	org TEXT NOT NULL,
	id TEXT NOT NULL,
	principal TEXT NOT NULL,
	credential BLOB,
	algorithm TEXT NOT NULL,
	PRIMARY KEY(org, id),
	UNIQUE(org, credential)
) STRICT;
CREATE INDEX IF NOT EXISTS server_keys_by_principal ON server_keys(org, principal);
CREATE TABLE IF NOT EXISTS server_policies (
	org TEXT PRIMARY KEY,
	signers INTEGER NOT NULL CHECK(signers IN (1, 2))
) STRICT;
CREATE TABLE IF NOT EXISTS server_drafts (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	org TEXT NOT NULL,
	tester TEXT NOT NULL REFERENCES server_testers(id),
	canonical BLOB NOT NULL,
	signers INTEGER NOT NULL CHECK(signers IN (1, 2)),
	published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0, 1)),
	expires INTEGER NOT NULL,
	expires_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_drafts_by_org ON server_drafts(org, published, seq);
CREATE TABLE IF NOT EXISTS server_approvals (
	grant_id TEXT NOT NULL REFERENCES server_drafts(id),
	principal TEXT NOT NULL,
	key_id TEXT NOT NULL,
	envelope BLOB NOT NULL,
	PRIMARY KEY(grant_id, principal),
	UNIQUE(grant_id, key_id)
) STRICT;
CREATE TABLE IF NOT EXISTS server_presenters (
	id TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES server_drafts(id),
	digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
	expires INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_presenters_by_grant ON server_presenters(grant_id, expires);
CREATE TABLE IF NOT EXISTS server_audit (
	seq INTEGER PRIMARY KEY,
	at TEXT NOT NULL,
	request_id TEXT NOT NULL,
	org TEXT NOT NULL,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	resource TEXT NOT NULL
) STRICT;`

func dbURI(path string, q url.Values) (string, error) {
	full, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	full = filepath.ToSlash(full)
	if !strings.HasPrefix(full, "/") {
		full = "/" + full
	}
	u := url.URL{Scheme: "file", Path: full, RawQuery: q.Encode()}
	return u.String(), nil
}

// A separate SQLite write lock makes a second scopexd instance fail closed.
// It is released by SQLite on process death and does not lock the log database.
func lockDatabase(ctx context.Context, path string) (func() error, error) {
	bad := errors.New("could not acquire exclusive scopexd database lease")
	// Resolve directory aliases before deriving the lock filename.
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, bad
	}
	path = filepath.Join(dir, filepath.Base(path)+".scopexd-lease")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		if file.Close() != nil {
			return nil, bad
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, bad
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, bad
	}
	uri, err := dbURI(path, url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(0)"}})
	if err != nil {
		return nil, bad
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, bad
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, bad
	}
	lease, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		db.Close()
		return nil, bad
	}
	return func() error { return errors.Join(lease.Rollback(), db.Close()) }, nil
}

func openState(ctx context.Context, path string) (*sql.DB, error) {
	bad := errors.New("could not initialise private server state")
	uri, err := dbURI(path, url.Values{"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"}})
	if err != nil {
		return nil, bad
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, bad
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		db.Close()
		return nil, bad
	}
	if _, err = tx.ExecContext(ctx, schema+testerAccessSchema+sessionSchema); err == nil {
		err = migrateDrafts(ctx, tx)
	}
	if err != nil {
		tx.Rollback()
		db.Close()
		return nil, bad
	}
	if err := tx.Commit(); err != nil {
		db.Close()
		return nil, bad
	}
	return db, nil
}

type sqlWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func transact(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type actor struct {
	org       string
	principal string
	tester    string
	admin     bool
}

func (a actor) id() string {
	if a.tester != "" {
		return a.tester
	}
	return a.principal
}

func (s *Server) audit(ctx context.Context, w sqlWriter, a actor, action, resource string) error {
	_, err := w.ExecContext(ctx, `INSERT INTO server_audit(at,request_id,org,actor,action,resource) VALUES (?,?,?,?,?,?)`,
		s.now().Format(time.RFC3339Nano), requestID(ctx), a.org, a.id(), action, resource)
	return err
}

type draft struct {
	seq      int64
	id       string
	org      string
	tester   string
	body     []byte
	required int
}

type scanner interface {
	Scan(...any) error
}

func scanDraft(row scanner) (draft, error) {
	var d draft
	err := row.Scan(&d.seq, &d.id, &d.org, &d.tester, &d.body, &d.required)
	if errors.Is(err, sql.ErrNoRows) {
		return d, store.ErrNotFound
	}
	return d, err
}

// getDraft hides an unpublished draft after 14 days. A grant in the log stays
// visible even when marking it as published failed.
func (s *Server) getDraft(ctx context.Context, id string, a actor) (draft, error) {
	d, err := scanDraft(s.state.QueryRowContext(ctx, `SELECT seq,id,org,tester,canonical,signers FROM server_drafts
		WHERE id=? AND ((?<>'' AND tester=?) OR (?<>'' AND org=?)) AND (published=1 OR created>=?
		OR EXISTS (SELECT 1 FROM grants WHERE grants.id=server_drafts.id))`,
		id, a.tester, a.tester, a.org, a.org, s.now().Add(-draftLifetime).Unix()))
	return d, err
}

func (s *Server) tester(ctx context.Context, id string) (grant.Tester, error) {
	var tester grant.Tester
	err := s.state.QueryRowContext(ctx, "SELECT name,public_key FROM server_testers WHERE id=?", id).
		Scan(&tester.Name, &tester.PublicKey)
	if errors.Is(err, sql.ErrNoRows) {
		err = store.ErrNotFound
	}
	return tester, err
}

// reconciled completes the records of a grant that is in the log but whose
// publication was not recorded. The caller sets the flag in the same transaction.
func (s *Server) reconciled(ctx context.Context, tx *sql.Tx, id, org string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM server_approvals WHERE grant_id=?", id); err != nil {
		return err
	}
	return s.audit(ctx, tx, actor{org: org}, "grant.issue.reconciled", id)
}

// Reconcile the derived pending-list flag if a process was interrupted after
// publishing in the core log and before marking the draft as published.
func (s *Server) reconcilePublication(ctx context.Context) error {
	var cursor int64
	for {
		rows, err := s.state.QueryContext(ctx, "SELECT seq,id FROM server_drafts WHERE published=0 AND seq>? ORDER BY seq LIMIT 100", cursor)
		if err != nil {
			return err
		}
		ids := make([]string, 0, 100)
		for rows.Next() {
			var id string
			if err := rows.Scan(&cursor, &id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		published := []string{}
		err = s.log.View(ctx, func(r store.Reader) error {
			for _, id := range ids {
				if _, err := r.Grant(id); err == nil {
					published = append(published, id)
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, id := range published {
			err := transact(ctx, s.state, func(tx *sql.Tx) error {
				var org string
				err := tx.QueryRowContext(ctx, "UPDATE server_drafts SET published=1 WHERE id=? RETURNING org", id).Scan(&org)
				if err != nil {
					return err
				}
				return s.reconciled(ctx, tx, id, org)
			})
			if err != nil {
				return err
			}
		}
	}
}

func opaqueID(prefix string) string { return prefix + "-" + authz.Token() }

func stableID(prefix string, parts ...string) string {
	raw, _ := canon.Marshal(parts)
	hash := canon.Sum(raw)
	return prefix + "-" + encodeURL(hash[:])
}
