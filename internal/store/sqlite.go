package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"

	_ "modernc.org/sqlite" // the "sqlite" driver
)

const schemaVersion = 2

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

// Version 2 gives each domain to one organisation and lets a reader page
// through the grants of one organisation without walking the whole log.
const schemaV2 = `
CREATE TABLE organisation_domains (
	domain TEXT PRIMARY KEY,
	org_id TEXT NOT NULL REFERENCES organisations(id)
) STRICT;
CREATE INDEX grants_by_issue ON grants(org_id, issue_idx);
CREATE INDEX grants_by_revocation ON grants(org_id, revoke_idx);
`

// Mode says whether OpenSQLite may make a new database.
type Mode int

const (
	// Existing opens a Scopex database and refuses everything else.
	Existing Mode = iota
	// Create also makes a missing database, or fills one that has no tables.
	Create
)

// SQLite is a WAL-backed store with private grant and evidence rows.
type SQLite struct {
	db *sql.DB
	// current is set once the schema is known to be schemaVersion.
	current atomic.Bool
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens a local Scopex database. A file that is not one is refused
// before anything in it is changed. A database of an earlier schema version is
// upgraded by its first Update, so that commands that only read leave it as it is.
func OpenSQLite(ctx context.Context, path string, mode Mode) (*SQLite, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid database path")
	}
	if mode == Create {
		file, err := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		switch {
		case err == nil:
			if file.Close() != nil {
				return nil, errors.New("could not create private database file")
			}
		case errors.Is(err, os.ErrNotExist):
			return nil, errors.New("the folder for the database does not exist; create it first")
		case !errors.Is(err, os.ErrExist):
			return nil, errors.New("could not create the database file; check that its folder is writable")
		}
	}
	info, err := os.Lstat(absolute)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoDatabase
	}
	if err != nil {
		return nil, errors.New("could not open database file")
	}
	if !privateFile(info) {
		return nil, errors.New("database must be a private regular file; remove access for group and others")
	}
	version, err := schemaIn(ctx, absolute)
	switch {
	case err != nil:
		return nil, err
	case version == 0 && mode != Create:
		return nil, ErrNotScopex
	case version < 0 || version > schemaVersion:
		return nil, unsupportedSchema(version)
	}

	// mode=rw: the driver itself must never create a file.
	db, err := openURI(absolute, url.Values{
		"mode":    {"rw"},
		"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"},
		"_txlock": {"immediate"},
	})
	if err != nil {
		return nil, storageError(err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	var journal string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil {
		db.Close()
		return nil, storageError(err)
	}
	if journal != "wal" {
		db.Close()
		return nil, errors.New("could not enable SQLite WAL mode")
	}
	s := &SQLite{db: db}
	s.current.Store(version == schemaVersion)
	if version == 0 {
		if err := s.create(ctx); err != nil {
			db.Close()
			return nil, err
		}
	}
	return s, nil
}

func privateFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0o077 == 0)
}

func openURI(absolute string, query url.Values) (*sql.DB, error) {
	path := filepath.ToSlash(absolute)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: query.Encode()}
	return sql.Open("sqlite", u.String())
}

// schemaIn reads the schema version of a file through a read-only connection.
// It returns 0 for a file without any table.
func schemaIn(ctx context.Context, absolute string) (int, error) {
	db, err := openURI(absolute, url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)"}})
	if err != nil {
		return 0, storageError(err)
	}
	defer db.Close()
	var objects, marked int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN type = 'table' AND name = 'scopex_schema' THEN 1 END)
		FROM sqlite_master`).Scan(&objects, &marked)
	if hasCode(err, codeNotADatabase) {
		return 0, ErrNotScopex
	}
	if err != nil {
		return 0, storageError(err)
	}
	if objects == 0 {
		return 0, nil
	}
	if marked == 0 {
		return 0, ErrNotScopex
	}
	var version int
	err = db.QueryRowContext(ctx, "SELECT version FROM scopex_schema WHERE id = 1").Scan(&version)
	// A table of that name without the version is another program's.
	if errors.Is(err, sql.ErrNoRows) || hasCode(err, codeError) {
		return 0, ErrNotScopex
	}
	if err != nil {
		return 0, storageError(err)
	}
	if version == 0 {
		return 0, unsupportedSchema(version)
	}
	return version, nil
}

func unsupportedSchema(version int) error {
	return fmt.Errorf("the database has schema version %d, which this version of Scopex does not support; use the version that wrote it, or a later one", version)
}

func (s *SQLite) Close() error { return storageError(s.db.Close()) }

// create fills an empty file. Another process may have done so since the file
// was looked at, so it checks again inside the transaction.
func (s *SQLite) create(ctx context.Context) error {
	return s.run(ctx, false, func(tx *transaction) error {
		err := tx.exec(`CREATE TABLE IF NOT EXISTS scopex_schema (
			id INTEGER PRIMARY KEY CHECK(id = 1), version INTEGER NOT NULL
		) STRICT`)
		if err != nil {
			return err
		}
		if _, err := tx.schema(); !errors.Is(err, ErrNotFound) {
			return err
		}
		if err := tx.exec(schemaV1 + schemaV2); err != nil {
			return err
		}
		return tx.exec("INSERT INTO scopex_schema(id, version) VALUES (1, ?)", schemaVersion)
	})
}

// upgrade brings a database of an earlier schema version up to date.
func (s *SQLite) upgrade(ctx context.Context) error {
	if s.current.Load() {
		return nil
	}
	err := s.run(ctx, false, func(tx *transaction) error {
		version, err := tx.schema()
		if err != nil || version == schemaVersion {
			return err
		}
		if version != 1 {
			return unsupportedSchema(version)
		}
		if err := tx.exec(schemaV2); err != nil {
			return err
		}
		registrations, err := tx.Registrations()
		if err != nil {
			return err
		}
		for _, r := range registrations {
			for _, domain := range r.Entry.Domains {
				// Version 1 let two organisations register one domain. Those
				// leaves cannot be taken back, so the first keeps the domain.
				if err := tx.exec("INSERT INTO organisation_domains(domain, org_id) VALUES (?, ?) ON CONFLICT(domain) DO NOTHING",
					domain, r.Entry.OrgID); err != nil {
					return err
				}
			}
		}
		return tx.exec("UPDATE scopex_schema SET version = ? WHERE id = 1", schemaVersion)
	})
	if err == nil {
		s.current.Store(true)
	}
	return err
}

func (s *SQLite) View(ctx context.Context, fn func(Reader) error) error {
	return s.run(ctx, true, func(tx *transaction) error { return fn(tx) })
}

func (s *SQLite) Update(ctx context.Context, fn func(Writer) error) error {
	if err := s.upgrade(ctx); err != nil {
		return err
	}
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

func (t *transaction) schema() (int, error) {
	var version int
	err := t.row("SELECT version FROM scopex_schema WHERE id = 1").Scan(&version)
	return version, storageError(err)
}
