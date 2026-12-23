package server

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	// maxEntryRange and maxRangeBytes bound one page of leaves.
	maxEntryRange = 256
	maxRangeBytes = 1 << 20

	auditReport = 10 * time.Second // between two progress lines
	auditRetry  = time.Minute      // after an audit that could not read the database
	writeProbe  = 10 * time.Second // between two attempts to write again
	// probeBytes is more than a revocation writes beside the row of its grant.
	probeBytes = 256 << 10
)

var (
	errLogBehind        = refusal{http.StatusServiceUnavailable, "log_behind_witness"}
	errLogDamaged       = refusal{http.StatusServiceUnavailable, "log_damaged"}
	errWitnessesPending = refusal{http.StatusServiceUnavailable, "waiting_for_witnesses"}
)

// initialiseLog refuses a database that does not match its newest checkpoint,
// that is older than the last published head, whose head lies in the future, or
// that holds no log unless the operator asked for a new one. A record without its
// log means that the database is lost or somewhere else, so it stops a new log
// as well.
func (s *Server) initialiseLog(ctx context.Context) error {
	var cp store.Checkpoint
	err := s.log.Update(ctx, func(w store.Writer) error {
		var err error
		cp, err = s.signer.CheckHead(w)
		empty := errors.Is(err, store.ErrNotFound)
		if err != nil && !empty {
			return err
		}
		if err := s.highWater.Check(w, s.signer.Origin()); err != nil {
			return err
		}
		if !empty {
			// Only the clock can stop this signature, which is thrown away.
			_, err := s.signer.Fresh(w, s.now())
			return err
		}
		size, err := w.LeafCount()
		switch {
		case err != nil:
			return err
		case size != 0:
			return errors.New("the log has entries and no checkpoint; run scopex log checkpoint first")
		case !s.cfg.InitLog:
			return errors.New("the database holds no log yet; start once with -init-log to create one")
		}
		cp, err = s.signer.Publish(w, s.now())
		return err
	})
	if err != nil {
		return err
	}
	if err := s.highWater.Record(cp.Head); err != nil {
		return err
	}
	return s.log.View(ctx, func(r store.Reader) error {
		registrations, err := r.Registrations()
		if err != nil {
			return err
		}
		for _, record := range registrations {
			proof, err := tlog.ProveInclusion(r, cp.Head.Size, record.Index)
			if err != nil {
				return err
			}
			if err := tlog.VerifyInclusion(cp.Head, record.Entry, proof); err != nil {
				return err
			}
			for _, domain := range record.Entry.Domains {
				// Earlier builds let two organisations register one domain. The
				// leaf cannot be taken back, so the first keeps the domain.
				if held, exists := s.domains[domain]; exists {
					s.logger.Warn("a domain is registered twice; the first registration counts",
						"first_leaf", held.Index, "ignored_leaf", record.Index)
					continue
				}
				s.domains[domain] = record
			}
		}
		return nil
	})
}

// appendLog is the only way scopexd adds to the log. In one transaction it
// refuses a database that was replaced by an older one or changed behind the
// server's back, runs change, signs the new head, and lets answer, if there is
// one, read under that head. The head is recorded outside the database before
// the caller can answer the client. The caller holds s.writes.
func (s *Server) appendLog(ctx context.Context, change func(store.Writer) error,
	answer func(store.Reader, store.Checkpoint) error) error {
	var cp store.Checkpoint
	err := s.log.Update(ctx, func(w store.Writer) error {
		if err := s.maySign(); err != nil {
			return err
		}
		if err := s.highWater.Check(w, s.signer.Origin()); err != nil {
			return logFault{err}
		}
		var err error
		cp, err = s.signer.Append(w, s.now(), change)
		if err != nil || answer == nil {
			return err
		}
		return answer(w, cp)
	})
	if err != nil {
		return err
	}
	// The entry is public now, so a failure here cannot undo it. The next write
	// records the head again.
	if err := s.highWater.Record(cp.Head); err != nil {
		s.logFailure(ctx, "the published head was not recorded", logFault{err})
	}
	return nil
}

// maySign refuses every signature of the log key while something shows that the
// stored log is not the one that was published: a second history could never be
// taken back, and a "not revoked" could be wrong.
func (s *Server) maySign() error {
	switch {
	case s.witnessAhead.Load() != 0:
		return errLogBehind
	case s.auditFailed.Load():
		return errLogDamaged
	case s.witnessesPending.Load():
		return errWitnessesPending
	}
	return nil
}

// viewRecorded runs read in a snapshot of the log, and once more in a new one if
// the log seems to be behind the record of its last head: a write that ended after
// the first snapshot was taken is recorded already.
func (s *Server) viewRecorded(ctx context.Context, read func(store.Reader) error) error {
	err := s.log.View(ctx, read)
	if errors.Is(err, logsign.ErrRolledBack) {
		err = s.log.View(ctx, read)
	}
	return err
}

// whileSigning guards a route whose answer rests on a fresh signature.
func (s *Server) whileSigning(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.maySign(); err != nil {
			failed(w, r, err)
			return
		}
		next(w, r)
	}
}

// auditLog compares the whole stored log with its signed head, once for each
// start. It runs beside the requests, because its time grows with the log and
// the log can never shrink. Only a database that could not be read is tried
// again: anything else needs an operator.
func (s *Server) auditLog(ctx context.Context, log store.Store) {
	started := time.Now()
	reported := started
	progress := func(done, total int64) {
		if time.Since(reported) >= auditReport {
			reported = time.Now()
			s.logger.Info("comparing the stored log with its signed head", "done", done, "entries", total)
		}
	}
	for {
		err := logsign.Audit(ctx, log, s.signer, progress)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			s.auditFailed.Store(false)
			s.logger.Info("the stored log matches its signed head", "duration_ms", time.Since(started).Milliseconds())
			return
		}
		s.auditFailed.Store(true)
		if databaseError(err) == nil {
			s.logFailure(ctx, "the stored log does not match its signed head: nothing is signed any more; "+
				"stop scopexd, run scopex log audit and find the cause", err)
			return
		}
		s.logFailure(ctx, "the stored log could not be checked: nothing is signed until a later check passes", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(auditRetry):
		}
	}
}

// logFault marks an error whose text holds no private data.
type logFault struct{ error }

func (f logFault) Unwrap() error { return f.error }

// databaseError returns the SQLite failure behind an error, or nil. The driver's
// own text is dropped, because it can quote stored values.
func databaseError(err error) *store.Error {
	var known *store.Error
	if errors.As(err, &known) {
		return known
	}
	var driver interface {
		error
		Code() int
	}
	if errors.As(err, &driver) {
		return &store.Error{Code: driver.Code()}
	}
	return nil
}

// failureCause returns the log attributes that say why an operation failed, for
// the errors whose text is known to hold no private data. It also remembers a
// failure that keeps the database from being written.
func (s *Server) failureCause(err error) []any {
	if failure := databaseError(err); failure != nil {
		s.storage.note(failure)
		return []any{"cause", failure.Error(), "sqlite_code", failure.Code}
	}
	var fault logFault
	if errors.As(err, &fault) {
		return []any{"cause", fault.Error()}
	}
	for _, known := range []error{logsign.ErrKeyMismatch, logsign.ErrHeadMismatch, logsign.ErrClockBehind, logsign.ErrRolledBack} {
		if errors.Is(err, known) {
			return []any{"cause", err.Error()}
		}
	}
	if errors.Is(err, store.ErrInconsistent) {
		return []any{"cause", store.ErrInconsistent.Error()}
	}
	return nil
}

// startError names the cause of a refused start. An operator has to tell a cause
// that another attempt can cure from a log that was changed or replaced.
func startError(ctx context.Context, step string, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%s: the time limit for the start has passed; another program may hold the database, or its disk is slow", step)
	case ctx.Err() != nil:
		return fmt.Errorf("%s: the start was interrupted", step)
	case errors.Is(err, store.ErrNoDatabase):
		return fmt.Errorf("%s: %w; only the first start of a new log needs -init-log", step, err)
	case errors.Is(err, logsign.ErrHeadMismatch), errors.Is(err, store.ErrInconsistent):
		return fmt.Errorf("%s: the database was changed or damaged, so do not replace it with an older copy before the cause is known: %w", step, err)
	}
	return fmt.Errorf("%s: %w", step, err)
}

// stateError is startError for the private tables, whose errors can quote them.
func stateError(ctx context.Context, step string, err error) error {
	if failure := databaseError(err); failure != nil {
		return startError(ctx, step, failure)
	}
	if errors.Is(err, store.ErrInconsistent) {
		return startError(ctx, step, store.ErrInconsistent)
	}
	return startError(ctx, step, errors.New("the stored records cannot be used"))
}

// watchedStore reports the outcome of every write.
type watchedStore struct {
	store.Store
	after func(error)
}

func (w watchedStore) Update(ctx context.Context, fn func(store.Writer) error) error {
	err := w.Store.Update(ctx, fn)
	w.after(err)
	return err
}

// writeHealth holds the failure that keeps the database from being written, such
// as a full disk, until the probe of writable succeeds. Any other write says little:
// a small one can still fit where a revocation does not.
type writeHealth struct {
	mu     sync.Mutex
	failed error
	probed time.Time
}

func (h *writeHealth) note(err error) {
	if !store.WriteFailure(err) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failed = err
}

func (h *writeHealth) recovered() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failed = nil
}

// failure returns what stopped the last write, and whether to try one now.
func (h *writeHealth) failure(now time.Time) (probe bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failed == nil || now.Sub(h.probed).Abs() < writeProbe {
		return false, h.failed
	}
	h.probed = now
	return true, h.failed
}

// writable reports a database that cannot be written. Nobody may send changes to
// a server that is not ready, so it tries writes of its own from time to time:
// saving the newest checkpoint again changes nothing, and a scratch table takes more
// room than the revocation of the largest grant. Its content cannot be compressed.
func (s *Server) writable(ctx context.Context) error {
	probe, failure := s.storage.failure(s.now())
	if !probe {
		return failure
	}
	// Emptying the write-ahead log first lets each attempt use the same room in it.
	// Otherwise failing attempts would take up whatever the operator frees.
	const empty = "PRAGMA wal_checkpoint(PASSIVE);"
	if _, err := s.state.ExecContext(ctx, empty); err != nil {
		return err
	}
	err := s.log.Update(ctx, func(w store.Writer) error {
		cp, err := w.LatestCheckpoint()
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(cp.Signed, cp.Extras)
	})
	if err != nil {
		return err
	}
	// Emptied again, it has room for the next real write.
	if _, err := s.state.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS server_probe (id INTEGER PRIMARY KEY, data BLOB NOT NULL) STRICT;
		INSERT OR REPLACE INTO server_probe (id, data)
			SELECT 1, randomblob(? + coalesce(max(length(body) + length(signatures)), 0)) FROM grants;
		DROP TABLE server_probe;`+empty, probeBytes); err != nil {
		return err
	}
	s.storage.recovered()
	return nil
}

type checkpointResponse struct {
	Size         int64       `json:"size"`
	Checkpoint   string      `json:"checkpoint"`
	LogPublicKey string      `json:"log_public_key"`
	Extras       tlog.Extras `json:"extras"`
}

func (s *Server) sendCheckpoint(w http.ResponseWriter, cp store.Checkpoint) {
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, checkpointResponse{cp.Head.Size, string(cp.Signed), s.signer.VerifierKey(), cp.Extras})
}

func (s *Server) latestCheckpoint(w http.ResponseWriter, r *http.Request) {
	var cp store.Checkpoint
	err := s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		cp, err = reader.LatestCheckpoint()
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendCheckpoint(w, cp)
}

func (s *Server) checkpointBySize(w http.ResponseWriter, r *http.Request) {
	size, err := index(r.PathValue("size"))
	if err != nil {
		failed(w, r, err)
		return
	}
	var cp store.Checkpoint
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		cp, err = reader.Checkpoint(size)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendCheckpoint(w, cp)
}

func (s *Server) logEntry(w http.ResponseWriter, r *http.Request) {
	i, err := index(r.PathValue("index"))
	if err != nil {
		failed(w, r, err)
		return
	}
	var leaf []byte
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		checkpoint, err := reader.LatestCheckpoint()
		if err != nil {
			return err
		}
		if i >= checkpoint.Head.Size {
			return store.ErrNotFound
		}
		leaf, err = reader.Leaf(i)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	writeRaw(w, http.StatusOK, leaf)
}

// logEntries returns consecutive leaves, so that a reader of the whole log needs
// one request for many. A page can be shorter than asked for.
func (s *Server) logEntries(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "from", "limit")
	from, fromErr := index(q.Get("from"))
	limit, limitErr := int64(maxEntryRange), error(nil)
	if q.Has("limit") {
		limit, limitErr = index(q.Get("limit"))
	}
	if err != nil || fromErr != nil || limitErr != nil || limit < 1 || limit > maxEntryRange {
		failed(w, r, errInvalid)
		return
	}
	entries := []jsontext.Value{}
	var size int64
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		cp, err := reader.LatestCheckpoint()
		if err != nil {
			return err
		}
		size = cp.Head.Size
		if from > size {
			return errInvalid
		}
		total := 0
		for i := from; i < min(size, from+limit); i++ {
			leaf, err := reader.Leaf(i)
			if err != nil {
				return err
			}
			if total += len(leaf); total > maxRangeBytes && i > from {
				break
			}
			entries = append(entries, leaf)
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, struct {
		Entries  []jsontext.Value `json:"entries"`
		From     int64            `json:"from"`
		TreeSize int64            `json:"tree_size"`
	}{entries, from, size})
}

func (s *Server) inclusionProof(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "size", "index")
	size, sizeErr := index(q.Get("size"))
	i, iErr := index(q.Get("index"))
	if err != nil || sizeErr != nil || iErr != nil || i >= size {
		failed(w, r, errInvalid)
		return
	}
	var proof tlog.InclusionProof
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		if _, err := reader.Checkpoint(size); err != nil {
			return err
		}
		var err error
		proof, err = tlog.ProveInclusion(reader, size, i)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	if proof.Hashes == nil {
		proof.Hashes = []tlog.Hash{}
	}
	writeJSON(w, http.StatusOK, proof)
}

func (s *Server) consistencyProof(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "from", "to")
	from, fErr := index(q.Get("from"))
	to, tErr := index(q.Get("to"))
	if err != nil || fErr != nil || tErr != nil || from > to {
		failed(w, r, errInvalid)
		return
	}
	var proof tlog.ConsistencyProof
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		for _, n := range []int64{from, to} {
			if _, err := reader.Checkpoint(n); err != nil {
				return err
			}
		}
		var err error
		proof, err = tlog.ProveConsistency(reader, from, to)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
	if proof.Hashes == nil {
		proof.Hashes = []tlog.Hash{}
	}
	writeJSON(w, http.StatusOK, proof)
}

type publicEntry struct {
	Index int64          `json:"index"`
	Entry jsontext.Value `json:"entry"`
}

func (s *Server) orgFeed(w http.ResponseWriter, r *http.Request) {
	q, err := query(r, "cursor", "limit")
	org := r.PathValue("org")
	cursor, limit, pageErr := pageNumbers(q.Get("cursor"), q.Get("limit"))
	if err != nil || pageErr != nil || !grant.ValidID(org) {
		failed(w, r, errInvalid)
		return
	}
	entries := make([]publicEntry, 0, limit)
	var size int64
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		registered, err := reader.Organisation(org)
		if err != nil {
			return err
		}
		cp, err := reader.LatestCheckpoint()
		if err != nil {
			return err
		}
		size = cp.Head.Size
		if registered.Index >= size {
			return store.ErrNotFound
		}
		if cursor > size {
			return errInvalid
		}
		// One position more than asked for shows whether another page follows.
		positions, err := reader.OrgLeaves(org, cursor, size, int(limit)+1)
		if err != nil {
			return err
		}
		cursor = size
		if len(positions) > int(limit) {
			positions = positions[:limit]
			cursor = positions[limit-1] + 1
		}
		for _, position := range positions {
			raw, err := reader.Leaf(position)
			if err != nil {
				return err
			}
			entry, err := tlog.DecodeEntry(raw)
			if err != nil {
				return err
			}
			if entry.OrgID != org {
				return store.ErrInconsistent
			}
			entries = append(entries, publicEntry{position, jsontext.Value(raw)})
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "next_cursor": cursor, "has_more": cursor < size, "tree_size": size,
	})
}

func pageNumbers(cursorValue, limitValue string) (int64, int64, error) {
	if cursorValue == "" {
		cursorValue = "0"
	}
	if limitValue == "" {
		limitValue = "50"
	}
	cursor, err := index(cursorValue)
	limit, limitErr := index(limitValue)
	if err != nil || limitErr != nil || limit < 1 || limit > 100 {
		return 0, 0, errInvalid
	}
	return cursor, limit, nil
}

func (s *Server) orgByDomain(w http.ResponseWriter, r *http.Request) {
	domain, _, err := grant.NormalizeDomain(r.PathValue("domain"))
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	s.domainsMu.RLock()
	record, ok := s.domains[domain]
	s.domainsMu.RUnlock()
	if !ok {
		failed(w, r, store.ErrNotFound)
		return
	}
	raw, err := record.Entry.Canonical()
	if err != nil {
		failed(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, http.StatusOK, publicEntry{record.Index, jsontext.Value(raw)})
}

func (s *Server) logRoutes() {
	s.mux.HandleFunc("GET /v1/log/checkpoints/latest", s.latestCheckpoint)
	s.mux.HandleFunc("GET /v1/log/checkpoints/timestamped", s.timestampedCheckpoint)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}", s.checkpointBySize)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}/anchoring", s.checkpointAnchoring)
	s.mux.HandleFunc("GET /v1/log/entries", s.logEntries)
	s.mux.HandleFunc("GET /v1/log/entries/{index}", s.logEntry)
	s.mux.HandleFunc("GET /v1/log/proofs/inclusion", s.inclusionProof)
	s.mux.HandleFunc("GET /v1/log/proofs/consistency", s.consistencyProof)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/entries", s.orgFeed)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/grants/{digest}/revocation", s.whileSigning(s.grantRevocation))
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/keys/{key}/revocation", s.whileSigning(s.keyRevocation))
	s.mux.HandleFunc("POST /v1/revocation-status", s.whileSigning(s.revocationStatus))
	s.mux.HandleFunc("GET /v1/orgs/{domain}", s.orgByDomain)
}
