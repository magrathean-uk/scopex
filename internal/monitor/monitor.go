// Package monitor independently verifies the Scopex public log and emits
// authenticated registration, key and grant events for one organisation and for
// any other organisation registered under a related domain.
package monitor

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	maxHeadResponse = 2 << 20   // Fits the largest core extras after base64 encoding.
	maxEntry        = 256 << 10 // Fits a registration with the largest valid domain list.
	maxPath         = 8 << 10
	maxState        = canon.MaxJSONBytes // The bound that also applies when saving.
	cursorBatch     = 32
	stateVersion    = 2
	conflictSuffix  = ".conflict.json"
)

var (
	// ErrInconsistent means that signed data contradicts itself or the saved state.
	ErrInconsistent = errors.New("INCONSISTENT LOG")
	// ErrUnavailable and ErrDelivery are worth another attempt.
	ErrUnavailable = errors.New("public log temporarily unavailable")
	ErrDelivery    = errors.New("webhook temporarily unavailable")
	// ErrCheck means that an answer could not be used to check the log.
	ErrCheck = errors.New("could not check the public log")
)

type Config struct {
	Server string
	// OrgID, Domains or both select what to watch. With OrgID alone, the domains
	// come from that organisation's own registration.
	OrgID        string
	Domains      []string
	Origin       string
	LogPublicKey string
	StatePath    string
	// Notify, if set, receives one line of status text at a time.
	Notify func(string)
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
	// OrgID is the configured organisation, or the first one found by domain.
	OrgID string `json:"org_id,omitempty"`
	// Replayed is non-zero when earlier leaves are read again for registrations.
	// Key and grant events of OrgID below it have been delivered before.
	Replayed int64 `json:"replayed,omitzero"`
	// Domains are those of the configured organisation's own registration.
	Domains []string       `json:"domains,omitempty"`
	Orgs    []registration `json:"organisations,omitempty"`
}

// registration records an org.register leaf whose organisation is followed.
type registration struct {
	OrgID   string   `json:"org_id"`
	Index   int64    `json:"index"`
	Domains []string `json:"domains,omitempty"` // The configured domains it relates to.
}

// Monitor owns one state file. Use one process per state path.
type Monitor struct {
	api       *url.URL
	config    Config
	state     state
	persisted state
	head      tlog.Head
	emit      Sink
	conflict  bool
	passed    bool
}

func Open(config Config, emit Sink) (*Monitor, error) {
	api, err := parseEndpoint(config.Server, false)
	if err != nil {
		return nil, err
	}
	if (config.OrgID == "" && len(config.Domains) == 0) || config.StatePath == "" || emit == nil {
		return nil, errors.New("monitor requires an organisation ID or domain, a state path and an event sink")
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
	initial := state{Version: stateVersion, OrgID: config.OrgID}
	var selectors []string
	if config.OrgID != "" {
		if !grant.ValidID(config.OrgID) {
			return nil, errors.New("invalid organisation ID")
		}
		selectors = append(selectors, "org:"+config.OrgID)
	}
	if len(config.Domains) != 0 {
		config.Domains, err = grant.NormalizeDomains(config.Domains)
		if err != nil {
			return nil, errors.New("invalid or repeated organisation domain")
		}
		slices.Sort(config.Domains)
		for _, domain := range config.Domains {
			selectors = append(selectors, "domain:"+domain)
		}
	}
	initial.Selector = strings.Join(selectors, ",")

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
	if err != nil || (loaded.Version != 1 && loaded.Version != stateVersion) || loaded.Selector != initial.Selector ||
		loaded.Cursor < 0 || loaded.Cursor > head.Size || loaded.Replayed < 0 || loaded.Replayed > head.Size ||
		(config.OrgID != "" && loaded.OrgID != config.OrgID) ||
		(loaded.OrgID != "" && !grant.ValidID(loaded.OrgID)) {
		return nil, errors.New("invalid or unrelated monitor state")
	}
	if loaded.Version == 1 {
		// Version 1 did not record registrations. Keep its checkpoint and read
		// the leaves again for them, without repeating delivered events.
		converted := state{Version: stateVersion, Selector: loaded.Selector, Checkpoint: loaded.Checkpoint, OrgID: loaded.OrgID}
		if loaded.OrgID != "" {
			converted.Replayed = loaded.Cursor // Without an organisation, nothing was delivered.
		}
		loaded = converted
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
	raw, err := fetch(ctx, u, limit)
	if errors.Is(err, ErrCheck) {
		return nil, fmt.Errorf("%w for /%s", err, path)
	}
	return raw, err
}

// malformed reports a successful answer that does not have the expected form.
func malformed(path string) error {
	return fmt.Errorf("%w: unexpected content with HTTP 200 for /%s", ErrCheck, path)
}

func describe(head tlog.Head) string {
	return fmt.Sprintf("size %d (root %s)", head.Size, base64.StdEncoding.EncodeToString(head.Root[:]))
}

func (m *Monitor) notify(format string, args ...any) {
	if m.config.Notify != nil {
		m.config.Notify(fmt.Sprintf(format, args...))
	}
}

// conflictRecord holds two signed checkpoints that cannot belong to one log.
type conflictRecord struct {
	Version         int                    `json:"v"`
	Origin          string                 `json:"origin"`
	LogPublicKey    string                 `json:"log_public_key"`
	SavedCheckpoint string                 `json:"saved_checkpoint"`
	Checkpoint      string                 `json:"checkpoint"`
	Consistency     *tlog.ConsistencyProof `json:"consistency,omitempty"`
}

// contradiction keeps the evidence before it reports that a signed checkpoint
// does not extend the saved one.
func (m *Monitor) contradiction(reason, signed string, head tlog.Head, proof *tlog.ConsistencyProof) error {
	path := m.config.StatePath + conflictSuffix
	raw, err := canon.Marshal(conflictRecord{1, m.config.Origin, m.config.LogPublicKey, m.state.Checkpoint, signed, proof})
	if err == nil {
		err = statefile.Create(path, raw)
	}
	outcome := "both signed checkpoints are saved in " + path
	if err != nil {
		outcome = "the evidence could not be saved in " + path
	}
	return fmt.Errorf("%w: %s from %s to %s; %s", ErrInconsistent, reason, describe(m.head), describe(head), outcome)
}

// unresolved refuses to go on while the evidence of an earlier conflict is there.
func (m *Monitor) unresolved() error {
	path := m.config.StatePath + conflictSuffix
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not check for the conflict file %s", path)
	}
	return fmt.Errorf("%w: an earlier conflict is recorded in %s; keep that file elsewhere before you run the monitor again", ErrInconsistent, path)
}

func (m *Monitor) acceptLatest(ctx context.Context) error {
	const path = "v1/log/checkpoints/latest"
	raw, err := m.get(ctx, path, maxHeadResponse, nil)
	if err != nil {
		return err
	}
	var response checkpointResponse
	if err := canon.Decode(raw, &response); err != nil || response.Size == nil || response.Extras.Validate() != nil {
		return malformed(path)
	}
	head, err := tlog.VerifyCheckpoint([]byte(response.Checkpoint), m.config.Origin, m.config.LogPublicKey)
	if err != nil || head.Size != *response.Size {
		return fmt.Errorf("%w: the answer for /%s is not a checkpoint signed by the pinned log key, or its size differs", ErrCheck, path)
	}
	first := m.state.Checkpoint == ""
	if !first {
		if head.Size < m.head.Size || head.Time.Before(m.head.Time) {
			return m.contradiction("checkpoint rolled back", response.Checkpoint, head, nil)
		}
		proof, err := m.consistency(ctx, m.head.Size, head.Size)
		if errors.Is(err, ErrCheck) {
			// Withholding the proof must not look better than a wrong one. It
			// proves no fork, so no conflict file blocks the next run.
			return fmt.Errorf("%w: nothing links the signed checkpoint %s to the saved %s: %v; the checkpoint is %q",
				ErrInconsistent, describe(head), describe(m.head), err, response.Checkpoint)
		}
		if err != nil {
			return err
		}
		if tlog.VerifyConsistency(m.head, head, proof) != nil {
			return m.contradiction("checkpoint fork or invalid consistency proof", response.Checkpoint, head, &proof)
		}
	}
	m.state.Checkpoint = response.Checkpoint
	if err := m.save(); err != nil {
		// Keep the in-memory head and cursor paired with the persisted record.
		m.state = m.persisted
		return err
	}
	m.head = head
	if first {
		m.notify("no saved checkpoint: accepted %s on trust", describe(head))
	}
	return nil
}

func (m *Monitor) consistency(ctx context.Context, from, to int64) (tlog.ConsistencyProof, error) {
	proof := tlog.ConsistencyProof{From: from, To: to}
	if from == 0 || from == to {
		return proof, nil
	}
	const path = "v1/log/proofs/consistency"
	raw, err := m.get(ctx, path, maxPath, url.Values{
		"from": {strconv.FormatInt(from, 10)}, "to": {strconv.FormatInt(to, 10)},
	})
	if err != nil {
		return proof, err
	}
	var response consistencyResponse
	if err := canon.Decode(raw, &response); err != nil || response.From == nil || response.To == nil ||
		*response.From != from || *response.To != to || response.Hashes == nil || len(response.Hashes) > 53 {
		return proof, malformed(path)
	}
	proof.Hashes = proofHashes(response.Hashes)
	return proof, nil
}

func (m *Monitor) includedEntry(ctx context.Context, index int64) (tlog.Entry, error) {
	indexText := strconv.FormatInt(index, 10)
	path := "v1/log/entries/" + indexText
	raw, err := m.get(ctx, path, maxEntry, nil)
	if err != nil {
		return tlog.Entry{}, err
	}
	entry, err := tlog.DecodeEntry(raw)
	if err != nil {
		return entry, malformed(path)
	}
	path = "v1/log/proofs/inclusion"
	raw, err = m.get(ctx, path, maxPath, url.Values{
		"index": {indexText}, "size": {strconv.FormatInt(m.head.Size, 10)},
	})
	if err != nil {
		return entry, err
	}
	var response inclusionResponse
	if err := canon.Decode(raw, &response); err != nil || response.Index == nil || *response.Index != index ||
		response.Hashes == nil || len(response.Hashes) > 52 {
		return entry, malformed(path)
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
	if err := m.unresolved(); err != nil {
		return err
	}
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
		before := m.state
		var alert, conflict bool
		if entry.Type == tlog.OrgRegister {
			alert, conflict = m.register(index, entry)
		} else {
			delivered := entry.OrgID == m.state.OrgID && index < m.state.Replayed
			alert = actionable(entry.Type) && m.follows(entry.OrgID) && !delivered
		}
		if alert {
			if err := m.emit(ctx, Event{m.head.Origin, index, entry}); err != nil {
				m.state = before // The leaf is processed again on the next attempt.
				return err
			}
		}
		if conflict {
			m.conflict = true
			m.notify("conflicting registration at leaf %d by organisation %s", index, entry.OrgID)
		}
		m.state.Cursor++
		if len(before.Domains) == 0 && len(m.state.Domains) != 0 && index > 0 {
			// The domains to watch are known only now. Read the earlier leaves
			// again for registrations that relate to them.
			m.state.Replayed = max(m.state.Replayed, index+1)
			m.state.Cursor = 0
		}
		if alert || len(m.state.Orgs) != len(before.Orgs) || m.state.Cursor%cursorBatch == 0 {
			if err := m.save(); err != nil {
				m.state = m.persisted
				return err
			}
		}
	}
	if err := m.save(); err != nil {
		return err
	}
	if !m.passed {
		m.passed = true
		m.notify("%s", m.summary())
	}
	return nil
}

// register records a registration that relates to a watched domain or repeats a
// followed organisation ID. It reports whether to deliver it, and whether it
// conflicts with what is already known.
func (m *Monitor) register(index int64, entry tlog.Entry) (alert, conflict bool) {
	known := false
	for _, org := range m.state.Orgs {
		if org.Index == index {
			return false, false // Recorded before the leaves were read again.
		}
		known = known || org.OrgID == entry.OrgID
	}
	watched := m.config.Domains
	if len(watched) == 0 {
		watched = m.state.Domains
	}
	var matches []string
	for _, domain := range watched {
		if slices.ContainsFunc(entry.Domains, func(name string) bool { return related(name, domain) }) {
			matches = append(matches, domain)
		}
	}
	claimed := slices.ContainsFunc(m.state.Orgs, func(org registration) bool {
		return org.OrgID != entry.OrgID &&
			slices.ContainsFunc(org.Domains, func(domain string) bool { return slices.Contains(matches, domain) })
	})
	own := entry.OrgID == m.config.OrgID
	if !own && !known && len(matches) == 0 {
		return false, false
	}
	switch {
	case own:
		// Only the first registration of the configured ID is expected, and only
		// if no other organisation has claimed the domain before it.
		conflict = known || claimed || (len(m.config.Domains) != 0 && len(matches) == 0)
		alert = conflict
	case known || m.config.OrgID != "":
		alert, conflict = true, true
	default:
		alert, conflict = true, claimed
	}
	if len(m.config.Domains) == 0 {
		matches = nil
		if own && !known {
			m.state.Domains = entry.Domains
		}
	}
	if m.state.OrgID == "" {
		m.state.OrgID = entry.OrgID
	}
	m.state.Orgs = append(m.state.Orgs, registration{entry.OrgID, index, matches})
	return alert, conflict
}

// related reports whether two normalised names are equal or one lies under the
// other, comparing whole labels.
func related(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func (m *Monitor) follows(id string) bool {
	return id == m.config.OrgID || slices.ContainsFunc(m.state.Orgs, func(org registration) bool { return org.OrgID == id })
}

// Conflict reports whether this process delivered a conflicting registration.
func (m *Monitor) Conflict() bool { return m.conflict }

// Found reports whether the log holds a registration for the selector: that of
// the configured organisation ID, if there is one, or of any watched domain.
func (m *Monitor) Found() bool {
	return slices.ContainsFunc(m.state.Orgs, func(org registration) bool {
		return m.config.OrgID == "" || org.OrgID == m.config.OrgID
	})
}

func (m *Monitor) summary() string {
	line := fmt.Sprintf("verified size %d, checkpoint time %s: ", m.head.Size, m.head.Time.Format(time.RFC3339))
	if !m.Found() {
		line += "no registration found for this selector"
	}
	var ids []string
	matched := make(map[string]bool)
	for _, org := range m.state.Orgs {
		if !slices.Contains(ids, org.OrgID) {
			ids = append(ids, org.OrgID)
		}
		for _, domain := range org.Domains {
			matched[domain] = true
		}
	}
	if len(ids) != 0 {
		if !m.Found() {
			line += "; related "
		}
		line += "organisation " + strings.Join(ids, ", ")
	}
	if missing := len(m.config.Domains) - len(matched); m.Found() && missing > 0 {
		line += fmt.Sprintf("; no registration for %d of %d watched domains", missing, len(m.config.Domains))
	}
	return line
}

func actionable(kind tlog.EntryType) bool {
	switch kind {
	case tlog.KeyAdd, tlog.KeyRevoke, tlog.GrantIssue, tlog.GrantRevoke:
		return true
	}
	return false
}

func (m *Monitor) save() error {
	if reflect.DeepEqual(m.state, m.persisted) {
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
			if !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrDelivery) {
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
