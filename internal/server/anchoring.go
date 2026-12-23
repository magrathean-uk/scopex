package server

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/store"
)

// AnchoringConfig turns on witness cosigning and OpenTimestamps anchoring.
// Both are off unless witnesses or calendars are listed. Failures are logged
// and retried; they do not block issuance or revocation. The one exception is a
// witness that has seen a larger tree: see cosignRound.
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
	stampedFor            = 15 * time.Second // as long as clients may keep the answer
)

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
	log = watchedStore{log, func(err error) {
		s.storage.note(err)
		if err == nil {
			a.stamped.forget()
		}
	}}
	if a.witnesses != nil {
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
		s.background.Go(func() {
			if err := anchor.RunAnchorer(ctx, log, anchor.WallClock{}, config); err != nil && !errors.Is(err, context.Canceled) {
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

// cosignLoop collects witness cosignatures for each new checkpoint after it is
// published. While some are missing, it asks again at the anchoring interval.
func (s *Server) cosignLoop(ctx context.Context, log store.Store) {
	ticker := time.NewTicker(s.anchoring.interval)
	defer ticker.Stop()
	round := cosigning{ahead: make(map[int]int64)}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.anchoring.nudge:
		case <-ticker.C:
		}
		if err := s.cosignRound(ctx, log, &round); err != nil && ctx.Err() == nil {
			s.logFailure(ctx, "could not read the newest checkpoint for the witnesses", err)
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
	ahead    map[int]int64 // larger trees that witnesses reported, by their number
}

// cosignRound asks the witnesses once. One that has cosigned a larger tree than
// the log now has shows that the database is an older copy. Then the server signs
// nothing until that witness cosigns again.
func (s *Server) cosignRound(ctx context.Context, log store.Store, round *cosigning) error {
	cp, err := newestCheckpoint(ctx, log)
	if err != nil || string(cp.Signed) == round.complete {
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
	if err != nil && len(result.Failures) == 0 {
		s.logger.Warn("witness cosigning incomplete", "size", cp.Head.Size, "error", err.Error())
		return nil
	}
	if len(result.Failures) == 0 {
		round.complete, round.answered = string(cp.Signed), true
	}
	silent := make(map[int]bool)
	for _, failure := range result.Failures {
		silent[failure.Witness] = true
		var larger *anchor.LargerTreeError
		if errors.As(failure, &larger) {
			round.ahead[failure.Witness] = larger.Size
		}
		s.logger.Warn("witness did not cosign", "witness", failure.Witness, "size", cp.Head.Size,
			"quorum_met", err == nil, "error", failure.Err.Error())
	}
	// A witness that is only unreachable does not take its word back.
	maps.DeleteFunc(round.ahead, func(witness int, _ int64) bool { return !silent[witness] })
	return s.compareWithWitnesses(ctx, log, round.ahead)
}

func (s *Server) compareWithWitnesses(ctx context.Context, log store.Store, ahead map[int]int64) error {
	if len(ahead) == 0 {
		s.witnessAhead.Store(0)
		return nil
	}
	// The log may have grown while the witnesses were asked.
	now, err := newestCheckpoint(ctx, log)
	if err != nil {
		return err
	}
	var largest int64
	for witness, size := range ahead {
		if size <= now.Head.Size {
			continue
		}
		largest = max(largest, size)
		s.logger.Error("a witness has cosigned a larger tree than this log has: nothing is signed any more; "+
			"stop scopexd and restore the newest database, or remove this witness from the configuration if you are sure that the database is the newest",
			"witness", witness, "witness_size", size, "log_size", now.Head.Size)
	}
	s.witnessAhead.Store(largest)
	return nil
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
