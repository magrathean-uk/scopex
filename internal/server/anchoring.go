package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/store"
)

// AnchoringConfig turns on witness cosigning and OpenTimestamps anchoring.
// Both are off unless witnesses or calendars are listed. Failures are logged
// and retried; they never block issuance or revocation.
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
)

type anchoring struct {
	witnesses *anchor.WitnessClient
	anchor    *anchor.AnchorConfig
	interval  time.Duration
	nudge     chan struct{}
	cancel    context.CancelFunc
	done      sync.WaitGroup
}

// nudgingStore wakes the cosigner after every committed log write by the
// service. The anchoring goroutines use the underlying store directly.
type nudgingStore struct {
	store.Store
	after func()
}

func (n nudgingStore) Update(ctx context.Context, fn func(store.Writer) error) error {
	err := n.Store.Update(ctx, fn)
	if err == nil {
		n.after()
	}
	return err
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

// start runs the configured background work until stop.
func (s *Server) startAnchoring(log store.Store) {
	a := s.anchoring
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	if a.witnesses != nil {
		a.witnesses.Report = func(err error) {
			s.logger.Warn("witness did not cosign, but the quorum is met", "error", err.Error())
		}
		a.done.Go(func() { s.cosignLoop(ctx, log) })
		a.wake()
	}
	if a.anchor != nil {
		config := *a.anchor
		config.Report = func(err error) {
			if !errors.Is(err, anchor.ErrTimestampPending) || errors.Is(err, anchor.ErrCalendar) {
				s.logger.Warn("checkpoint anchoring failed", "class", anchoringFailure(err), "error", err.Error())
			}
		}
		a.done.Go(func() {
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

func (s *Server) stopAnchoring() {
	if s.anchoring != nil && s.anchoring.cancel != nil {
		s.anchoring.cancel()
		s.anchoring.done.Wait()
	}
}

// cosignLoop collects witness cosignatures for each new checkpoint after it is
// published, and retries the latest one at the anchoring interval.
func (s *Server) cosignLoop(ctx context.Context, log store.Store) {
	ticker := time.NewTicker(s.anchoring.interval)
	defer ticker.Stop()
	var complete string
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.anchoring.nudge:
		case <-ticker.C:
		}
		var cp store.Checkpoint
		err := log.View(ctx, func(r store.Reader) error {
			var err error
			cp, err = r.LatestCheckpoint()
			return err
		})
		if err != nil || string(cp.Signed) == complete {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, cosignTimeout)
		_, err = anchor.AttachCosignatures(attempt, log, cp, s.anchoring.witnesses)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				s.logger.Warn("witness cosigning incomplete", "size", cp.Head.Size, "error", err.Error())
			}
			continue
		}
		complete = string(cp.Signed)
	}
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
	cosignatures := cp.Extras.Cosignatures
	if cosignatures == nil {
		cosignatures = [][]byte{}
	}
	w.Header().Set("Cache-Control", "public, max-age=15")
	writeJSON(w, http.StatusOK, anchoringResponse{cp.Head.Size, string(cp.Signed), s.signer.VerifierKey(), cosignatures, cp.Extras.TimestampProof})
}
