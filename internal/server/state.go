package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	// sweepInterval is the shortest time between two sweeps that requests start.
	sweepInterval       = time.Minute
	maintenanceInterval = time.Hour
	auditBatch          = 1000
	// idleTesterLife is how long an account stays that has no draft, no allow-list
	// entry and no live token in all that time.
	idleTesterLife      = 90 * 24 * time.Hour
	tokenChangesPerDay  = 50
	dailyWindow         = 24 * time.Hour
	lowDiskSpaceWarning = "low_disk_space"
)

const serverSchemaVersion = 2

// versionSchema holds the version of the server tables and the time of the last
// sweep. The log has a version of its own.
const versionSchema = `
CREATE TABLE IF NOT EXISTS server_schema (
	id INTEGER PRIMARY KEY CHECK(id = 1),
	version INTEGER NOT NULL,
	swept INTEGER NOT NULL DEFAULT 0
) STRICT;`

// The tables of drafts, approvals and the audit trail. The other files of this
// package declare the tables they own. The creator of a draft is the tester
// account or the member that made it, and empty where that is not known.
const schema = `
CREATE TABLE IF NOT EXISTS server_drafts (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	org TEXT NOT NULL,
	tester TEXT NOT NULL REFERENCES server_testers(id),
	canonical BLOB NOT NULL,
	signers INTEGER NOT NULL CHECK(signers IN (1, 2)),
	published INTEGER NOT NULL DEFAULT 0 CHECK(published IN (0, 1)),
	expires INTEGER NOT NULL,
	expires_at TEXT NOT NULL,
	created INTEGER NOT NULL DEFAULT 0,
	creator TEXT NOT NULL DEFAULT '',
	request_key TEXT,
	request_digest BLOB
) STRICT;
CREATE INDEX IF NOT EXISTS server_drafts_by_org ON server_drafts(org, published, seq);
CREATE INDEX IF NOT EXISTS server_drafts_by_tester ON server_drafts(tester, published, created);
CREATE INDEX IF NOT EXISTS server_drafts_open ON server_drafts(created, expires) WHERE published=0;
CREATE UNIQUE INDEX IF NOT EXISTS server_drafts_by_request ON server_drafts(creator, request_key) WHERE request_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS server_approvals (
	grant_id TEXT NOT NULL REFERENCES server_drafts(id),
	principal TEXT NOT NULL,
	key_id TEXT NOT NULL,
	envelope BLOB NOT NULL,
	PRIMARY KEY(grant_id, principal),
	UNIQUE(grant_id, key_id)
) STRICT;
CREATE TABLE IF NOT EXISTS server_audit (
	seq INTEGER PRIMARY KEY,
	at TEXT NOT NULL,
	request_id TEXT NOT NULL,
	org TEXT NOT NULL,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	resource TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS server_idle_testers (
	tester TEXT PRIMARY KEY REFERENCES server_testers(id),
	since INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS server_token_changes (
	tester TEXT PRIMARY KEY,
	day INTEGER NOT NULL,
	changes INTEGER NOT NULL
) STRICT;`

// migrateV2 changes the tables of a database without a version number. The audit
// trail knows who made each draft.
const migrateV2 = `
ALTER TABLE server_drafts ADD COLUMN creator TEXT NOT NULL DEFAULT '';
ALTER TABLE server_drafts ADD COLUMN request_key TEXT;
ALTER TABLE server_drafts ADD COLUMN request_digest BLOB;
UPDATE server_drafts SET creator=a.actor
	FROM (SELECT resource,actor FROM server_audit WHERE action='grant.draft.create') AS a
	WHERE a.resource=server_drafts.id;`

var errNewerState = errors.New("the server tables were written by a later version of scopexd; start that version or a later one")

// migrateState makes the server tables of a new database, or brings those of an
// earlier version up to date.
func migrateState(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, versionSchema); err != nil {
		return err
	}
	var version int
	err := tx.QueryRowContext(ctx, `SELECT version FROM server_schema WHERE id=1`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		// Tables without a version number are version 1, and no tables version 0.
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='server_drafts'`).Scan(&version)
	}
	if err != nil {
		return err
	}
	if version > serverSchemaVersion {
		return errNewerState
	}
	if version == 1 {
		if _, err := tx.ExecContext(ctx, migrateV2); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, accountSchema+keySchema+schema+presenterSchema+testerAccessSchema+sessionSchema); err != nil {
		return err
	}
	if err := migrateAccounts(ctx, tx); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO server_schema(id,version) VALUES (1,?)
		ON CONFLICT(id) DO UPDATE SET version=excluded.version`, serverSchemaVersion)
	return err
}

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

func openState(ctx context.Context, path string) (*sql.DB, error) {
	bad := errors.New("could not initialise private server state")
	// The error of a statement can quote it, so only the SQLite code gets out.
	refuse := func(err error) error {
		if failure := databaseError(err); failure != nil {
			return fmt.Errorf("could not initialise private server state: %w", failure)
		}
		return bad
	}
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
		return nil, refuse(err)
	}
	if err := migrateState(ctx, tx); err != nil {
		tx.Rollback()
		db.Close()
		if errors.Is(err, errNewerState) {
			return nil, err
		}
		return nil, refuse(err)
	}
	if err := tx.Commit(); err != nil {
		db.Close()
		return nil, refuse(err)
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
	creator  string
	body     []byte
	required int
}

// madeByTester reports whether the tester's account made the draft itself.
func (d draft) madeByTester() bool { return d.creator == d.tester }

type scanner interface {
	Scan(...any) error
}

func scanDraft(row scanner) (draft, error) {
	var d draft
	err := row.Scan(&d.seq, &d.id, &d.org, &d.tester, &d.creator, &d.body, &d.required)
	if errors.Is(err, sql.ErrNoRows) {
		return d, store.ErrNotFound
	}
	return d, err
}

// getDraft hides an unpublished draft after 14 days. A grant in the log stays
// visible even when marking it as published failed. A tester account that proved
// its key also reads what names the same key under an account from before that
// proof was asked for.
func (s *Server) getDraft(ctx context.Context, id string, a actor) (draft, error) {
	d, err := scanDraft(s.state.QueryRowContext(ctx, `SELECT seq,id,org,tester,creator,canonical,signers FROM server_drafts
		WHERE id=? AND ((?<>'' AND tester IN (SELECT x.id FROM server_testers AS own JOIN server_testers AS x
			ON x.id=own.id OR (own.fingerprint IS NOT NULL AND x.public_key=own.public_key) WHERE own.id=?))
			OR (?<>'' AND org=?)) AND (published=1 OR created>=?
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

// reconcilePublication corrects the pending list at the start if the process was
// interrupted after publishing in the core log and before marking the draft as
// published.
func (s *Server) reconcilePublication(ctx context.Context) error {
	return transact(ctx, s.state, func(tx *sql.Tx) error { return s.markIssued(ctx, tx) })
}

// sweepFromRequest sweeps at most once a minute, however many requests ask for
// it. Limits must not depend on it: they leave out what has expired. Its first
// statement takes the write lock. The caller holds s.writes.
func (s *Server) sweepFromRequest(ctx context.Context, tx *sql.Tx) error {
	now := s.now()
	// A time in the future comes from a clock that was set back.
	result, err := tx.ExecContext(ctx, `UPDATE server_schema SET swept=? WHERE swept<=? OR swept>?`,
		now.Unix(), now.Add(-sweepInterval).Unix(), now.Unix())
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	return s.sweepDrafts(ctx, tx)
}

// maintain sweeps expired records and watches the disk until ctx ends.
func (s *Server) maintain(ctx context.Context) {
	if s.lowDiskSpace() {
		s.reportStorage(ctx)
	}
	timer := time.NewTimer(sweepInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.sweep(ctx); err != nil && ctx.Err() == nil {
			s.logFailure(ctx, "the sweep of expired records failed", err)
		}
		s.reportStorage(ctx)
		timer.Reset(maintenanceInterval)
	}
}

// sweep deletes expired drafts and invitations, tester accounts that nobody
// uses, and audit records past their retention.
func (s *Server) sweep(ctx context.Context) error {
	if err := s.sweepAccounts(ctx); err != nil {
		return err
	}
	if s.cfg.AuditRetentionDays == 0 {
		return nil
	}
	cutoff := s.now().AddDate(0, 0, -s.cfg.AuditRetentionDays)
	for {
		more, err := s.sweepAudit(ctx, cutoff)
		if err != nil || !more {
			return err
		}
	}
}

func (s *Server) sweepAccounts(ctx context.Context) error {
	s.writes.Lock()
	defer s.writes.Unlock()
	return transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE server_schema SET swept=?`, s.now().Unix()); err != nil {
			return err
		}
		if err := s.sweepDrafts(ctx, tx); err != nil {
			return err
		}
		return s.sweepTesters(ctx, tx)
	})
}

// sweepAudit deletes one batch from the old end of the audit trail, so that a
// revocation never waits for all of them, and reports whether there may be more.
// Stored times have zero to nine decimals. Without the final Z they sort by time as
// text; with it they do not, because a point and a digit both sort before a Z.
func (s *Server) sweepAudit(ctx context.Context, cutoff time.Time) (bool, error) {
	s.writes.Lock()
	defer s.writes.Unlock()
	result, err := s.state.ExecContext(ctx, `DELETE FROM server_audit WHERE rtrim(at,'Z')<? AND seq IN
		(SELECT seq FROM server_audit ORDER BY seq LIMIT ?)`, strings.TrimSuffix(cutoff.Format(time.RFC3339Nano), "Z"), auditBatch)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == auditBatch, err
}

// idleTesters selects the accounts without a draft, an allow-list entry and a
// token that is live at the time it takes. An account that never proved its key
// has no fingerprint, so an entry for that key does not keep it.
const idleTesters = `SELECT t.id FROM server_testers AS t
	WHERE NOT EXISTS (SELECT 1 FROM server_drafts AS d WHERE d.tester=t.id)
	AND NOT EXISTS (SELECT 1 FROM server_tokens AS k WHERE k.tester=t.id AND k.expires>?)
	AND (t.fingerprint IS NULL OR t.fingerprint NOT IN (SELECT fingerprint FROM server_tester_allows))`

// endIdleTime forgets since when the accounts that the query selects are idle.
// Whatever gives an account a draft, an allow-list entry or a token calls it in
// the same transaction, because that can be gone again before the next sweep
// looks. The sweep that finds the account idle again starts a new period.
func endIdleTime(ctx context.Context, tx *sql.Tx, ids string, args ...any) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM server_idle_testers WHERE tester IN (`+ids+`)`, args...)
	return err
}

// sweepTesters deletes accounts that were idle for 90 days without a break, with
// the names in them. The holder of the key can sign up again and then gets a new account.
func (s *Server) sweepTesters(ctx context.Context, tx *sql.Tx) error {
	now := s.now()
	today := now.Unix() / int64(dailyWindow/time.Second)
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_token_changes WHERE day<?`, today); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_idle_testers WHERE tester NOT IN (`+idleTesters+`)`, now.Unix()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_idle_testers(tester,since)
		SELECT id,? FROM server_testers WHERE id IN (`+idleTesters+`)`, now.Unix(), now.Unix()); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `DELETE FROM server_idle_testers WHERE since<=? RETURNING tester`, now.Add(-idleTesterLife).Unix())
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_tokens WHERE tester=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_testers WHERE id=?`, id); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, actor{}, "tester.expire", id); err != nil {
			return err
		}
	}
	return nil
}

// dailyLimitError is a refusal by a daily limit that knows when it ends.
type dailyLimitError struct{ wait time.Duration }

func (dailyLimitError) Error() string { return errQuota.Error() }

func (dailyLimitError) Is(target error) bool { return target == errQuota }

// failedWithDetail is failed for a request with a draft: it also says which field
// is wrong.
func failedWithDetail(w http.ResponseWriter, r *http.Request, err error) {
	if field, ok := errors.AsType[*grant.FieldError](err); ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_draft", "request_id": requestID(r.Context()),
			"field": field.Field, "index": field.Index, "reason": field.Reason})
		return
	}
	failed(w, r, err)
}

// dailyLimit refuses the next leaf when limit leaves of its kind were published
// within 24 hours. The query lists their positions, newest first. The log itself
// is counted, because the audit trail and private rows can be incomplete. The
// caller holds s.writes.
func (s *Server) dailyLimit(ctx context.Context, limit int, positions string, args ...any) error {
	var position int64
	err := s.state.QueryRowContext(ctx, positions+` LIMIT 1 OFFSET ?`, append(args, limit-1)...).Scan(&position)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// The first checkpoint that covers a leaf has the time of its publication.
	var signed []byte
	err = s.state.QueryRowContext(ctx, `SELECT signed FROM checkpoints WHERE size>? ORDER BY size,serial LIMIT 1`, position).Scan(&signed)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("no checkpoint covers a stored leaf")
	}
	if err != nil {
		return err
	}
	head, err := tlog.ReadCheckpoint(signed)
	if err != nil {
		return err
	}
	if wait := head.Time.Add(dailyWindow).Sub(s.now()); wait > 0 {
		return dailyLimitError{wait}
	}
	return nil
}

// countTokenChange refuses a tester account that made its daily number of new
// tokens. Each one leaves an audit record, so a loop would fill the disk.
func (s *Server) countTokenChange(ctx context.Context, tx *sql.Tx, tester string) error {
	now := s.now()
	day := now.Truncate(dailyWindow)
	result, err := tx.ExecContext(ctx, `INSERT INTO server_token_changes(tester,day,changes) VALUES (?,?,1)
		ON CONFLICT(tester) DO UPDATE SET changes=CASE WHEN day=excluded.day THEN changes+1 ELSE 1 END,day=excluded.day
		WHERE day<>excluded.day OR changes<?`, tester, day.Unix()/int64(dailyWindow/time.Second), tokenChangesPerDay)
	if err := affected(result, err); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return dailyLimitError{day.Add(dailyWindow).Sub(now)}
		}
		return err
	}
	return nil
}

func (s *Server) lowDiskSpace() bool {
	if s.cfg.MinFreeBytes == 0 {
		return false
	}
	free, err := freeBytes(filepath.Dir(s.cfg.Database))
	return err == nil && free < s.cfg.MinFreeBytes
}

// storageWarnings are the notes for /readyz. They do not make the server
// unready, because it can still write.
func (s *Server) storageWarnings() []string {
	if s.lowDiskSpace() {
		return []string{lowDiskSpaceWarning}
	}
	return nil
}

func (s *Server) reportStorage(ctx context.Context) {
	var size int64
	for _, suffix := range []string{"", "-wal"} {
		if info, err := os.Stat(s.cfg.Database + suffix); err == nil {
			size += info.Size()
		}
	}
	attrs := []any{"database_bytes", size}
	free, err := freeBytes(filepath.Dir(s.cfg.Database))
	if err == nil {
		attrs = append(attrs, "free_bytes", free)
	} else if !errors.Is(err, errors.ErrUnsupported) {
		s.logFailure(ctx, "the free disk space could not be read", err)
	}
	if err == nil && s.cfg.MinFreeBytes != 0 && free < s.cfg.MinFreeBytes {
		s.logger.Warn("little space is left on the disk with the database: free some or enlarge it, because nobody can revoke a grant once it is full",
			append(attrs, "min_free_bytes", s.cfg.MinFreeBytes)...)
		return
	}
	s.logger.Info("storage", attrs...)
}

func opaqueID(prefix string) string { return prefix + "-" + authz.Token() }

func stableID(prefix string, parts ...string) string {
	raw, _ := canon.Marshal(parts)
	hash := canon.Sum(raw)
	return prefix + "-" + encodeURL(hash[:])
}
