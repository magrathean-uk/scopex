package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"modernc.org/sqlite"
)

const schemaVersion = 1

const schemaV1 = `
CREATE TABLE leaves (
	idx INTEGER PRIMARY KEY CHECK(idx >= 0),
	body BLOB NOT NULL
) STRICT;
CREATE TABLE hashes (
	idx INTEGER PRIMARY KEY CHECK(idx >= 0),
	hash BLOB NOT NULL CHECK(length(hash) = 32)
) STRICT;
CREATE TABLE organisations (
	id TEXT PRIMARY KEY,
	register_idx INTEGER NOT NULL UNIQUE REFERENCES leaves(idx),
	evidence BLOB
) STRICT;
CREATE TABLE signer_keys (
	org_id TEXT NOT NULL REFERENCES organisations(id),
	key_id TEXT NOT NULL,
	fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
	add_idx INTEGER NOT NULL UNIQUE REFERENCES leaves(idx),
	revoke_idx INTEGER UNIQUE REFERENCES leaves(idx),
	PRIMARY KEY(org_id, key_id),
	UNIQUE(org_id, fingerprint)
) STRICT;
CREATE TABLE grants (
	id TEXT PRIMARY KEY,
	org_id TEXT NOT NULL REFERENCES organisations(id),
	digest BLOB NOT NULL CHECK(length(digest) = 32),
	issue_idx INTEGER NOT NULL UNIQUE REFERENCES leaves(idx),
	body BLOB NOT NULL,
	signatures BLOB NOT NULL,
	revoke_idx INTEGER UNIQUE REFERENCES leaves(idx),
	UNIQUE(org_id, digest)
) STRICT;
CREATE TABLE checkpoints (
	serial INTEGER PRIMARY KEY,
	size INTEGER NOT NULL CHECK(size >= 0),
	signed BLOB NOT NULL UNIQUE,
	extras BLOB NOT NULL
) STRICT;
CREATE INDEX checkpoints_by_size ON checkpoints(size DESC, serial DESC);
`

// SQLite is a WAL-backed store with private grant and evidence rows.
type SQLite struct {
	db *sql.DB
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens or creates a local SQLite file and applies schema migrations.
func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid database path")
	}
	name, err := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if err := name.Close(); err != nil {
			return nil, errors.New("could not create private database file")
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, errors.New("could not open database file")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() ||
		(runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("database must be a private regular file")
	}

	uriPath := filepath.ToSlash(absolute)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	query := url.Values{
		"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"},
		"_txlock": {"immediate"},
	}
	u.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, storageError(err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		db.Close()
		return nil, errors.New("could not enable SQLite WAL mode")
	}
	s := &SQLite{db: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLite) Close() error { return storageError(s.db.Close()) }

func (s *SQLite) migrate(ctx context.Context) error {
	return s.Update(ctx, func(w Writer) error {
		tx := w.(*transaction)
		err := tx.exec(`CREATE TABLE IF NOT EXISTS scopex_schema (
			id INTEGER PRIMARY KEY CHECK(id = 1), version INTEGER NOT NULL
		) STRICT`)
		if err != nil {
			return err
		}
		var version int
		err = tx.row("SELECT version FROM scopex_schema WHERE id = 1").Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			if err := tx.exec(schemaV1); err != nil {
				return err
			}
			return tx.exec("INSERT INTO scopex_schema(id, version) VALUES (1, ?)", schemaVersion)
		}
		if err != nil {
			return storageError(err)
		}
		if version != schemaVersion {
			return errors.New("unsupported SQLite schema version")
		}
		return nil
	})
}

func (s *SQLite) View(ctx context.Context, fn func(Reader) error) error {
	return s.run(ctx, true, func(tx *transaction) error { return fn(tx) })
}

func (s *SQLite) Update(ctx context.Context, fn func(Writer) error) error {
	return s.run(ctx, false, func(tx *transaction) error { return fn(tx) })
}

func (s *SQLite) run(ctx context.Context, readOnly bool, fn func(*transaction) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	view := &transaction{ctx: ctx, tx: tx, readOnly: readOnly}
	if err := fn(view); err != nil {
		return err
	}
	if view.failure != nil {
		return view.failure
	}
	return storageError(tx.Commit())
}

type transaction struct {
	ctx      context.Context
	tx       *sql.Tx
	readOnly bool
	failure  error
}

func (t *transaction) row(query string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(t.ctx, query, args...)
}

func (t *transaction) exec(query string, args ...any) error {
	if t.readOnly {
		return errors.New("cannot write in a read transaction")
	}
	_, err := t.tx.ExecContext(t.ctx, query, args...)
	return storageError(err)
}

func storageError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var dbErr *sqlite.Error
	if errors.As(err, &dbErr) && dbErr.Code()&0xff == 19 { // SQLITE_CONSTRAINT
		return ErrConflict
	}
	return errors.New("SQLite operation failed")
}
