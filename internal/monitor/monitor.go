// Package monitor independently verifies the Scopex public log and emits
// authenticated key and grant events for one organisation.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	maxHeadResponse = 2 << 20 // Fits the largest core extras after base64 encoding.
	maxEntry        = 64 << 10
	maxPath         = 8 << 10
	maxState        = 2*tlog.MaxCheckpointBytes + 4096 // Allows quoted note extensions.
	cursorBatch     = 32
)

var (
	ErrInconsistent = errors.New("INCONSISTENT LOG")
	ErrUnavailable  = errors.New("public log temporarily unavailable")
)

type Config struct {
	Server       string
	OrgID        string
	Domain       string
	Origin       string
	LogPublicKey string
	StatePath    string
}

type Event struct {
	Origin string     `json:"origin"`
	Index  int64      `json:"index"`
	Entry  tlog.Entry `json:"entry"`
}

type Sink func(context.Context, Event) error

type state struct {
	Version    int    `json:"v"`
	Selector   string `json:"selector"`
	Checkpoint string `json:"checkpoint"`
	Cursor     int64  `json:"cursor"`
	OrgID      string `json:"org_id,omitempty"`
}

// Monitor owns one state file. Use one process per state path.
type Monitor struct {
	api       *url.URL
	config    Config
	state     state
	persisted state
	head      tlog.Head
	emit      Sink
}

func Open(config Config, emit Sink) (*Monitor, error) {
	api, err := parseEndpoint(config.Server, false)
	if err != nil {
		return nil, err
	}
	if (config.OrgID == "") == (config.Domain == "") || config.StatePath == "" || emit == nil {
		return nil, errors.New("monitor requires one organisation selector, a state path and an event sink")
	}
	if len(config.LogPublicKey) > 512 {
		return nil, errors.New("invalid pinned log key")
	}
	verifier, err := note.NewVerifier(config.LogPublicKey)
	if err != nil {
		return nil, errors.New("invalid pinned log key")
	}
	if config.Origin == "" {
		config.Origin = verifier.Name()
	}
	if config.Origin != verifier.Name() {
		return nil, errors.New("monitor origin does not match the pinned log key")
	}
	initial := state{Version: 1, OrgID: config.OrgID}
	if config.OrgID != "" {
		if !grant.ValidID(config.OrgID) {
			return nil, errors.New("invalid organisation ID")
		}
		initial.Selector = "org:" + config.OrgID
	} else {
		normalized, _, err := grant.NormalizeDomain(config.Domain)
		if err != nil {
			return nil, errors.New("invalid organisation domain")
		}
		config.Domain = normalized
		initial.Selector = "domain:" + normalized
	}

	m := &Monitor{api: api, config: config, state: initial, head: tlog.Head{Origin: config.Origin}, emit: emit}
	raw, err := statefile.Read(config.StatePath, maxState)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var loaded state
	if err := canon.Decode(raw, &loaded); err != nil {
		return nil, err
	}
	head, err := tlog.VerifyCheckpoint([]byte(loaded.Checkpoint), config.Origin, config.LogPublicKey)
	if err != nil || loaded.Version != initial.Version || loaded.Selector != initial.Selector ||
		loaded.Cursor < 0 || loaded.Cursor > head.Size ||
		(config.OrgID != "" && loaded.OrgID != config.OrgID) ||
		(loaded.OrgID != "" && !grant.ValidID(loaded.OrgID)) {
		return nil, errors.New("invalid or unrelated monitor state")
	}
	m.state, m.persisted, m.head = loaded, loaded, head
	return m, nil
}

type checkpointResponse struct {
	Size         *int64      `json:"size"`
	Checkpoint   string      `json:"checkpoint"`
	LogPublicKey string      `json:"log_public_key"`
	Extras       tlog.Extras `json:"extras"`
}

type consistencyResponse struct {
	From   *int64         `json:"from"`
	To     *int64         `json:"to"`
	Hashes []canon.Digest `json:"hashes"`
}

type inclusionResponse struct {
	Index  *int64         `json:"index"`
	Hashes []canon.Digest `json:"hashes"`
}

func proofHashes(raw []canon.Digest) []tlog.Hash {
	hashes := make([]tlog.Hash, len(raw))
	for i, hash := range raw {
		hashes[i] = tlog.Hash(hash)
	}
	return hashes
}

func (m *Monitor) get(ctx context.Context, path string, limit int64, query url.Values) ([]byte, error) {
	u := m.api.JoinPath(path)
	u.RawQuery = query.Encode()
	return fetch(ctx, u, limit)
}

func evidenceError(err error, detail string) error {
	if errors.Is(err, ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %s", ErrInconsistent, detail)
}

func (m *Monitor) acceptLatest(ctx context.Context) error {
	raw, err := m.get(ctx, "v1/log/checkpoints/latest", maxHeadResponse, nil)
	if err != nil {
		return evidenceError(err, "could not retrieve the latest checkpoint")
	}
	var response checkpointResponse
	if err := canon.Decode(raw, &response); err != nil || response.Size == nil || response.Extras.Validate() != nil {
		return fmt.Errorf("%w: malformed checkpoint response", ErrInconsistent)
	}
	head, err := tlog.VerifyCheckpoint([]byte(response.Checkpoint), m.config.Origin, m.config.LogPublicKey)
	if err != nil || head.Size != *response.Size {
		return fmt.Errorf("%w: invalid checkpoint signature or size", ErrInconsistent)
	}
	if m.state.Checkpoint != "" {
		if head.Size < m.head.Size || head.Time.Before(m.head.Time) {
			return fmt.Errorf("%w: checkpoint rolled back from size %d to %d", ErrInconsistent, m.head.Size, head.Size)
		}
		proof, err := m.consistency(ctx, m.head.Size, head.Size)
		if err != nil {
			return err
		}
		if tlog.VerifyConsistency(m.head, head, proof) != nil {
			return fmt.Errorf("%w: checkpoint fork or invalid consistency proof from %d to %d", ErrInconsistent, m.head.Size, head.Size)
		}
	}
	m.state.Checkpoint = response.Checkpoint
	if err := m.save(); err != nil {
		// Keep the in-memory head and cursor paired with the persisted record.
		m.state = m.persisted
		return err
	}
	m.head = head
	return nil
}

func (m *Monitor) consistency(ctx context.Context, from, to int64) (tlog.ConsistencyProof, error) {
	proof := tlog.ConsistencyProof{From: from, To: to}
	if from == 0 || from == to {
		return proof, nil
	}
	raw, err := m.get(ctx, "v1/log/proofs/consistency", maxPath, url.Values{
		"from": {strconv.FormatInt(from, 10)}, "to": {strconv.FormatInt(to, 10)},
	})
	if err != nil {
		return proof, evidenceError(err, "could not retrieve a consistency proof")
	}
	var response consistencyResponse
	if err := canon.Decode(raw, &response); err != nil || response.From == nil || response.To == nil ||
		*response.From != from || *response.To != to || response.Hashes == nil || len(response.Hashes) > 53 {
		return proof, fmt.Errorf("%w: malformed consistency proof", ErrInconsistent)
	}
	proof.Hashes = proofHashes(response.Hashes)
	return proof, nil
}

func (m *Monitor) includedEntry(ctx context.Context, index int64) (tlog.Entry, error) {
	indexText := strconv.FormatInt(index, 10)
	raw, err := m.get(ctx, "v1/log/entries/"+indexText, maxEntry, nil)
	if err != nil {
		return tlog.Entry{}, evidenceError(err, "could not retrieve a committed log entry")
	}
	entry, err := tlog.DecodeEntry(raw)
	if err != nil {
		return entry, fmt.Errorf("%w: invalid leaf %d", ErrInconsistent, index)
	}
	raw, err = m.get(ctx, "v1/log/proofs/inclusion", maxPath, url.Values{
		"index": {indexText}, "size": {strconv.FormatInt(m.head.Size, 10)},
	})
	if err != nil {
		return entry, evidenceError(err, "could not retrieve an inclusion proof")
	}
	var response inclusionResponse
	if err := canon.Decode(raw, &response); err != nil || response.Index == nil || *response.Index != index ||
		response.Hashes == nil || len(response.Hashes) > 52 {
		return entry, fmt.Errorf("%w: invalid inclusion proof for leaf %d", ErrInconsistent, index)
	}
	proof := tlog.InclusionProof{Index: index, Hashes: proofHashes(response.Hashes)}
	if tlog.VerifyInclusion(m.head, entry, proof) != nil {
		return entry, fmt.Errorf("%w: leaf %d fails inclusion", ErrInconsistent, index)
	}
	return entry, nil
}

// Poll verifies a signed checkpoint and every new leaf up to its size. Walking
// every position prevents a server from quietly omitting matching feed entries.
func (m *Monitor) Poll(ctx context.Context) error {
	if err := m.acceptLatest(ctx); err != nil {
		return err
	}
	for m.state.Cursor < m.head.Size {
		if err := ctx.Err(); err != nil {
			return err
		}
		index := m.state.Cursor
		entry, err := m.includedEntry(ctx, index)
		if err != nil {
			return err
		}
		registration := m.config.Domain != "" && entry.Type == tlog.OrgRegister && slices.Contains(entry.Domains, m.config.Domain)
		if registration {
			if m.state.OrgID != "" && m.state.OrgID != entry.OrgID {
				return fmt.Errorf("%w: domain registered to multiple organisations", ErrInconsistent)
			}
			m.state.OrgID = entry.OrgID
		}
		alert := entry.OrgID == m.state.OrgID && actionable(entry.Type)
		if alert {
			if err := m.emit(ctx, Event{m.head.Origin, index, entry}); err != nil {
				return err
			}
		}
		m.state.Cursor++
		if alert || registration || m.state.Cursor%cursorBatch == 0 {
			if err := m.save(); err != nil {
				m.state = m.persisted
				return err
			}
		}
	}
	return m.save()
}

func actionable(kind tlog.EntryType) bool {
	switch kind {
	case tlog.KeyAdd, tlog.KeyRevoke, tlog.GrantIssue, tlog.GrantRevoke:
		return true
	}
	return false
}

func (m *Monitor) save() error {
	if m.state == m.persisted {
		return nil
	}
	raw, err := canon.Marshal(m.state)
	if err != nil {
		return err
	}
	if err := statefile.Replace(m.config.StatePath, raw); err != nil {
		return err
	}
	m.persisted = m.state
	return nil
}

// Follow polls until cancellation or a permanent verification or delivery error.
func (m *Monitor) Follow(ctx context.Context, interval time.Duration, transient func(error)) error {
	if interval <= 0 {
		return errors.New("monitor poll interval must be positive")
	}
	for {
		err := m.Poll(ctx)
		if err != nil {
			if !errors.Is(err, ErrUnavailable) {
				return err
			}
			if transient != nil {
				transient(err)
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
