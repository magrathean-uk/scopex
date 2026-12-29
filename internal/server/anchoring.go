package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// AnchoringConfig turns on witness cosigning and OpenTimestamps anchoring.
// Both are off unless witnesses or calendars are listed. Failures are logged
// and retried; they do not block issuance or revocation, with two exceptions: the
// first seconds after a start, until each witness has answered (see witnessWait), and
// a witness that proves that the log went back (see compareWithWitnesses).
type AnchoringConfig struct {
	Witnesses       []WitnessConfig `json:"witnesses,omitempty"`
	WitnessQuorum   int             `json:"witness_quorum,omitempty"`
	Calendars       []string        `json:"calendars,omitempty"`
	CalendarAliases []string        `json:"calendar_aliases,omitempty"`
	BitcoinExplorer string          `json:"bitcoin_explorer,omitempty"`
	IntervalSeconds int             `json:"interval_seconds,omitempty"`
	ProgressFile    string          `json:"progress_file,omitempty"`
}

type WitnessConfig struct {
	URL string `json:"url"`
	Key string `json:"key"`
}

const (
	defaultAnchorInterval = 10 * time.Minute
	defaultExplorer       = "https://mempool.space/api"
	cosignTimeout         = 30 * time.Second
	witnessRetry          = time.Second      // between two rounds while nothing is signed
	stampedFor            = 15 * time.Second // as long as clients may keep the answer

	// witnessWarning is the note for /readyz about a conflict without a proof.
	witnessWarning = "witness_conflict_unproved"
)

// witnessWait is how long a start waits for the answer of each witness before it
// signs. It leaves room for one request that times out. Tests change it.
var witnessWait = 20 * time.Second

type anchoring struct {
	witnesses *anchor.WitnessClient
	anchor    *anchor.AnchorConfig
	interval  time.Duration
	nudge     chan struct{}
	stamped   stampedCheckpoint
}

func newAnchoring(cfg *AnchoringConfig, database string, log store.Store) (*anchoring, error) {
	a := &anchoring{nudge: make(chan struct{}, 1), interval: defaultAnchorInterval}
	if cfg == nil {
		return a, nil
	}
	if cfg.IntervalSeconds < 0 || cfg.IntervalSeconds > 86400 {
		return nil, errors.New("invalid anchoring interval")
	}
	if cfg.IntervalSeconds > 0 {
		a.interval = time.Duration(cfg.IntervalSeconds) * time.Second
	}
	if len(cfg.Witnesses) > 0 {
		quorum := cfg.WitnessQuorum
		if quorum == 0 {
			quorum = len(cfg.Witnesses)
		}
		endpoints := make([]anchor.WitnessEndpoint, 0, len(cfg.Witnesses))
		for _, w := range cfg.Witnesses {
			endpoints = append(endpoints, anchor.WitnessEndpoint{URL: w.URL, VerifierKey: w.Key})
		}
		client, err := anchor.NewWitnessClient(endpoints, quorum, anchor.StoreConsistency(log))
		if err != nil {
			return nil, errors.New("invalid witness configuration")
		}
		a.witnesses = client
	} else if cfg.WitnessQuorum > 0 {
		return nil, errors.New("anchoring witness_quorum requires witnesses")
	}
	if len(cfg.Calendars) > 0 {
		timestamps, err := anchor.NewTimestampClient(cfg.Calendars, cfg.CalendarAliases, anchor.HTTPCalendars{})
		if err != nil {
			return nil, errors.New("invalid calendar configuration")
		}
		explorer := cfg.BitcoinExplorer
		if explorer == "" {
			explorer = defaultExplorer
		}
		headers, err := anchor.NewExplorerHeaders(explorer)
		if err != nil {
			return nil, errors.New("invalid Bitcoin explorer configuration")
		}
		progress := cfg.ProgressFile
		if progress == "" {
			progress = database + ".anchor-progress"
		}
		a.anchor = &anchor.AnchorConfig{Timestamps: timestamps, Headers: headers, ProgressPath: progress,
			Interval: a.interval, RetryMin: min(a.interval, 30*time.Second), RetryMax: max(a.interval, time.Hour)}
	} else if cfg.BitcoinExplorer != "" || cfg.ProgressFile != "" || len(cfg.CalendarAliases) > 0 {
		return nil, errors.New("anchoring options require calendars")
	}
	return a, nil
}

func (a *anchoring) wake() {
	select {
	case a.nudge <- struct{}{}:
	default:
	}
}

// startAnchoring runs the configured background work until ctx ends. Its own
// writes do not wake the cosigner, which would then never rest.
func (s *Server) startAnchoring(ctx context.Context, log store.Store) {
	a := s.anchoring
	log = watchedStore{log, s.storage.note}
	if a.witnesses != nil {
		if limit := witnessWait; limit > 0 {
			s.witnessesPending.Store(true)
			s.logger.Info("nothing is signed until each witness has answered", "longest_wait_seconds", limit.Seconds())
			s.background.Go(func() { s.waitForWitnesses(ctx, limit) })
		}
		s.background.Go(func() { s.cosignLoop(ctx, log) })
		a.wake()
	}
	if a.anchor != nil {
		config := *a.anchor
		config.Report = func(err error) {
			if !errors.Is(err, anchor.ErrTimestampPending) || errors.Is(err, anchor.ErrCalendar) {
				s.logger.Warn("checkpoint anchoring failed", "class", anchoringFailure(err), "error", err.Error())
			}
		}
		// Only the anchorer changes timestamp proofs. A cosignature leaves them as they
		// are, so it does not make the next request look for the newest one again.
		stamping := watchedStore{log, func(err error) {
			if err == nil {
				a.stamped.forget()
			}
		}}
		s.background.Go(func() {
			if err := anchor.RunAnchorer(ctx, stamping, anchor.WallClock{}, config); err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Error("anchorer stopped", "error", err.Error())
			}
		})
	}
}

// anchoringFailure names the part of the evidence chain that needs attention.
func anchoringFailure(err error) string {
	switch {
	case errors.Is(err, anchor.ErrHeaderSource):
		return "bitcoin_explorer"
	case errors.Is(err, anchor.ErrCalendar):
		return "calendar"
	}
	return "other"
}

// waitForWitnesses ends the time in which nothing is signed after a start. Only a
// witness may know that the whole folder was restored from an older copy.
func (s *Server) waitForWitnesses(ctx context.Context, limit time.Duration) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(limit):
	}
	if s.witnessesPending.CompareAndSwap(true, false) {
		s.logger.Warn("not every witness has answered since the start: signing begins all the same; " +
			"make sure that the database is the newest, and find out why the witness does not answer")
	}
}

// cosignLoop collects witness cosignatures for each new checkpoint after it is
// published. While some are missing, it asks again at the anchoring interval, and
// sooner while nothing is signed for want of an answer.
func (s *Server) cosignLoop(ctx context.Context, log store.Store) {
	ticker := time.NewTicker(s.anchoring.interval)
	defer ticker.Stop()
	soon := time.NewTicker(witnessRetry)
	defer soon.Stop()
	round := cosigning{heard: make(map[int]bool), doubtful: make(map[int]bool)}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.anchoring.nudge:
		case <-ticker.C:
		case <-soon.C:
			if !s.witnessesPending.Load() {
				soon.Stop()
				continue
			}
		}
		if err := s.cosignRound(ctx, log, &round); err != nil && ctx.Err() == nil {
			s.logFailure(ctx, "could not compare the stored log with the witnesses", err)
		}
	}
}

// cosigning is what the cosigner keeps between two rounds.
type cosigning struct {
	complete string // the checkpoint that every witness has cosigned
	// answered says that every witness has cosigned a checkpoint since the start.
	// Until then all are asked, also those whose cosignature is stored: a restored
	// database brings its cosignatures along, and only the witness knows better.
	answered bool
	// The witnesses that have cosigned or shown their checkpoint since the start,
	// and those whose last answer was a conflict without a proof, by their number.
	heard, doubtful map[int]bool
	// lost is a witnessed tree that this log signed and does not contain. It stays
	// until the log contains it, whatever the witness says later.
	lost tlog.Head
}

// cosignRound asks the witnesses once and compares the log with what those hold that
// refuse to cosign.
func (s *Server) cosignRound(ctx context.Context, log store.Store, round *cosigning) error {
	cp, err := newestCheckpoint(ctx, log)
	if err != nil || (string(cp.Signed) == round.complete && round.lost.Size == 0) {
		return err
	}
	ask := anchor.AttachCosignatures
	if round.answered {
		ask = anchor.AttachMissingCosignatures
	}
	attempt, cancel := context.WithTimeout(ctx, cosignTimeout)
	result, err := ask(attempt, log, cp, s.anchoring.witnesses)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	quorumMet := !errors.Is(err, anchor.ErrWitnessQuorum)
	var unsaved *anchor.SaveError
	if errors.As(err, &unsaved) {
		s.logger.Warn("witness cosignatures not saved", "size", cp.Head.Size, "quorum_met", quorumMet, "error", unsaved.Err.Error())
	}
	if err != nil && len(result.Failures) == 0 {
		if unsaved == nil {
			s.logger.Warn("witness cosigning incomplete", "size", cp.Head.Size, "error", err.Error())
		}
		return nil
	}
	failed := make(map[int]bool)
	for _, failure := range result.Failures {
		failed[failure.Witness] = true
		s.logger.Warn("witness did not cosign", "witness", failure.Witness, "size", cp.Head.Size,
			"quorum_met", quorumMet, "error", failure.Err.Error())
	}
	if err := s.compareWithWitnesses(ctx, log, round, result.Failures); err != nil {
		return err
	}
	if len(result.Failures) == 0 {
		round.complete, round.answered = string(cp.Signed), true
	}
	witnesses := len(s.cfg.Anchoring.Witnesses)
	for witness := 1; witness <= witnesses; witness++ {
		if !failed[witness] {
			round.heard[witness] = true
			delete(round.doubtful, witness)
		}
	}
	s.witnessDoubt.Store(len(round.doubtful) != 0)
	if len(round.heard) == witnesses {
		s.witnessesPending.Store(false)
	}
	return nil
}

// compareWithWitnesses stops every signature while a witness holds a tree that this
// log's key signed and the stored log does not contain. Then the database is an older
// copy, also if it has grown since. What a witness only claims stops nothing, or one
// of them could end the log with a number that no log can reach.
func (s *Server) compareWithWitnesses(ctx context.Context, log store.Store, round *cosigning, failures []anchor.WitnessFailure) error {
	return log.View(ctx, func(r store.Reader) error {
		// The log may have grown while the witnesses were asked.
		now, err := r.LatestCheckpoint()
		if err != nil {
			return err
		}
		lost := tlog.Head{}
		if round.lost.Size != 0 {
			if known, err := contains(r, now.Head, round.lost); err != nil {
				return err
			} else if !known {
				lost = round.lost
			}
		}
		for _, failure := range failures {
			var conflict *anchor.ConflictError
			if !errors.As(failure, &conflict) {
				continue // A witness that is only unreachable takes nothing back.
			}
			delete(round.doubtful, failure.Witness)
			held, err := tlog.VerifyCheckpoint(conflict.Checkpoint, s.signer.Origin(), s.signer.VerifierKey())
			if err == nil {
				known, err := contains(r, now.Head, held)
				if err != nil {
					return err
				}
				round.heard[failure.Witness] = true
				if !known {
					lost = held
					continue
				}
			}
			var larger *anchor.LargerTreeError
			if errors.As(conflict, &larger) && larger.Size <= now.Head.Size {
				continue
			}
			round.doubtful[failure.Witness] = true
			s.logger.Error("a witness reports a conflict with this log but shows no checkpoint that proves it, so signing does not stop for it; "+
				"compare the witness's newest checkpoint with this log, and remove the witness from the configuration if its report is wrong",
				"witness", failure.Witness, "log_size", now.Head.Size, "error", conflict.Error())
		}
		round.lost = lost
		s.witnessAhead.Store(lost.Size)
		if lost.Size > now.Head.Size {
			s.logger.Error("a witness has cosigned a larger tree than this log has: nothing is signed any more; "+
				"this log's own key signed that tree, so stop scopexd and restore the newest database",
				"witness_size", lost.Size, "log_size", now.Head.Size)
		} else if lost.Size != 0 {
			s.logger.Error("a witness has cosigned another history of this log: nothing is signed any more; "+
				"this log's own key signed both, so the database went on from an older copy; stop scopexd and keep the database",
				"witness_size", lost.Size, "log_size", now.Head.Size)
		}
		return nil
	})
}

// contains reports whether the stored log, whose newest head is now, continues held.
func contains(r store.Reader, now, held tlog.Head) (bool, error) {
	if held.Size > now.Size {
		return false, nil
	}
	proof, err := tlog.ProveConsistency(r, held.Size, now.Size)
	if err != nil {
		return false, err
	}
	return tlog.VerifyConsistency(held, now, proof) == nil, nil
}

func newestCheckpoint(ctx context.Context, log store.Store) (cp store.Checkpoint, err error) {
	err = log.View(ctx, func(r store.Reader) error {
		cp, err = r.LatestCheckpoint()
		return err
	})
	return cp, err
}

type anchoringResponse struct {
	Size           int64    `json:"size"`
	Checkpoint     string   `json:"checkpoint"`
	LogPublicKey   string   `json:"log_public_key"`
	Cosignatures   [][]byte `json:"cosignatures"`
	TimestampProof []byte   `json:"timestamp_proof,omitempty"`
}

// checkpointAnchoring returns the latest witness and timestamp evidence saved
// for one checkpoint. Verify it with `scopex anchor verify`.
func (s *Server) checkpointAnchoring(w http.ResponseWriter, r *http.Request) {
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
	s.sendAnchoring(w, cp)
}

func (s *Server) sendAnchoring(w http.ResponseWriter, cp store.Checkpoint) {
	cosignatures := cp.Extras.Cosignatures
	if cosignatures == nil {
		cosignatures = [][]byte{}
	}
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, anchoringResponse{cp.Head.Size, string(cp.Signed), s.signer.VerifierKey(), cosignatures, cp.Extras.TimestampProof})
}

// timestampedCheckpoint returns the same for the newest checkpoint that has a
// timestamp proof, because in a busy log most checkpoints never get one.
func (s *Server) timestampedCheckpoint(w http.ResponseWriter, r *http.Request) {
	size, err := s.anchoring.stamped.find(r.Context(), s.state, s.now())
	if err != nil {
		failed(w, r, err)
		return
	}
	var cp store.Checkpoint
	err = s.log.View(r.Context(), func(reader store.Reader) error {
		var err error
		cp, err = reader.Checkpoint(size)
		if err == nil && len(cp.Extras.TimestampProof) == 0 {
			return store.ErrNotFound
		}
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.sendAnchoring(w, cp)
}

// stampedCheckpoint remembers the size of the newest checkpoint with a timestamp
// proof. Finding it can mean to read every checkpoint, and anybody may ask.
type stampedCheckpoint struct {
	mu    sync.Mutex
	size  int64 // -1 if there is none
	known time.Time
}

func (c *stampedCheckpoint) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.known = time.Time{}
}

func (c *stampedCheckpoint) find(ctx context.Context, db *sql.DB, now time.Time) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.known).Abs() >= stampedFor {
		// The extras are canonical JSON, in which base64 text cannot hold the
		// quoted name. Only the last note of a size can be asked for.
		err := db.QueryRowContext(ctx, `SELECT size FROM checkpoints AS c WHERE instr(extras, ?)>0
			AND NOT EXISTS (SELECT 1 FROM checkpoints AS later WHERE later.size=c.size AND later.serial>c.serial)
			ORDER BY size DESC LIMIT 1`, []byte(`"timestamp_proof":`)).Scan(&c.size)
		if errors.Is(err, sql.ErrNoRows) {
			c.size = -1
		} else if err != nil {
			return 0, err
		}
		c.known = now
	}
	if c.size < 0 {
		return 0, store.ErrNotFound
	}
	return c.size, nil
}
