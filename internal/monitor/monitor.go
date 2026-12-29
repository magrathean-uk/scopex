// Package monitor independently verifies the Scopex public log and emits
// authenticated registration, key and grant events for one organisation and for
// any other organisation registered under a related domain.
package monitor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	// MaxEndpointBytes bounds the URL of a server or webhook.
	MaxEndpointBytes = 4096

	maxHeadResponse = 2 << 20   // Fits the largest core extras after base64 encoding.
	maxEntry        = 256 << 10 // Fits a registration with the largest valid domain list.
	maxPath         = 8 << 10
	maxState        = canon.MaxJSONBytes // The bound that also applies when saving.
	cursorBatch     = 32
	stateVersion    = 3
	conflictSuffix  = ".conflict.json"
	lockSuffix      = ".lock"

	// maxAttempts and stalledPasses separate a short fault from evidence that a
	// server withholds: requests for one document before the server is asked for
	// its checkpoint again, and checks in a row that ended at the same position.
	maxAttempts   = 5
	stalledPasses = 3

	issuedBytes = 16      // Kept of each grant digest, enough to recognise it.
	maxIssued   = 200_000 // Keeps the state within maxState. The oldest go first.
	maxKeys     = 4096    // Also for maxState, at up to about 420 bytes each.
	passBatch   = 5 * time.Minute
)

var (
	// ErrInconsistent means that signed data contradicts itself or the saved state.
	ErrInconsistent = errors.New("INCONSISTENT LOG")
	// ErrWithheld means that the server answers, but keeps refusing evidence
	// that its own signed checkpoint commits to.
	ErrWithheld = errors.New("EVIDENCE WITHHELD")
	// ErrUnwitnessed means that a checkpoint stayed without its witness quorum.
	ErrUnwitnessed = errors.New("WITNESS QUORUM MISSING")
	// ErrUnavailable and ErrDelivery are worth another attempt.
	ErrUnavailable = errors.New("public log temporarily unavailable")
	ErrDelivery    = errors.New("webhook temporarily unavailable")
	// ErrCheck means that an answer could not be used to check the log.
	ErrCheck = errors.New("could not check the public log")
	// ErrLocked means that another process uses the state file.
	ErrLocked = errors.New("the monitor state file is in use by another process")

	// errAnswering marks evidence that failed again after the server had
	// answered for its checkpoint.
	errAnswering = errors.New("the server answers for its checkpoint")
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
	// Witnesses is the quorum that each checkpoint needs within WitnessGrace,
	// by default DefaultWitnessGrace. Without keys, witnesses are not checked.
	Witnesses    cosign.Policy
	WitnessGrace time.Duration
	// WebAuthn is needed to check revocations signed with a passkey.
	WebAuthn sig.WebAuthnPolicy
	// Notify, if set, receives one line of status text at a time.
	Notify func(string)
	// Alarm, if set, receives what ends or endangers the monitoring.
	Alarm func(context.Context, Alarm) error
	// Heartbeat, if set, is called after a complete check, but not more often
	// than HeartbeatEvery.
	Heartbeat      func(context.Context, Heartbeat) error
	HeartbeatEvery time.Duration
}

// Problem says why an authentic log entry should not be there.
type Problem string

const (
	ConflictingRegistration    Problem = "conflicting_registration"
	RevocationSignatureInvalid Problem = "revocation_signature_invalid"
	RevocationKeyUnknown       Problem = "revocation_key_unknown"
	GrantIssuedAgain           Problem = "grant_issued_again"
)

type Event struct {
	Kind   string     `json:"kind"` // "entry"
	Origin string     `json:"origin"`
	Index  int64      `json:"index"`
	Entry  tlog.Entry `json:"entry"`
	// CoveredBy is the first checkpoint this monitor saw that covers the entry.
	// The times in the entry are statements about the event, not its publication.
	CoveredBy Coverage  `json:"covered_by"`
	Problems  []Problem `json:"problems,omitempty"`
	// SignatureUnchecked marks a revocation that was not checked, because it is
	// signed with a passkey and no relying party is configured, or because the
	// monitor no longer keeps every key of the organisation.
	SignatureUnchecked bool `json:"signature_unchecked,omitzero"`
}

type Coverage struct {
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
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
	// Rechecked is non-zero while leaves that version 2 handled are read again
	// for their keys and grants. Below it, only problems are delivered.
	Rechecked int64 `json:"rechecked,omitzero"`
	// Domains are those of the configured organisation's own registration.
	Domains []string       `json:"domains,omitempty"`
	Orgs    []registration `json:"organisations,omitempty"`
	// Keys and Issued describe the followed organisations' leaves below Cursor.
	// Issued holds the first issuedBytes of each issued grant digest.
	Keys   []signerKey `json:"keys,omitempty"`
	Issued []byte      `json:"issued,omitempty"`
	// Stalled counts checks in a row that ended at the same missing evidence.
	Stalled  int   `json:"stalled,omitzero"`
	LastPass *pass `json:"last_pass,omitempty"`
}

// registration records an org.register leaf whose organisation is followed.
type registration struct {
	OrgID   string   `json:"org_id"`
	Index   int64    `json:"index"`
	Domains []string `json:"domains,omitempty"` // The configured domains it relates to.
	// KeysDropped means that Keys lacks some keys of this organisation.
	KeysDropped bool `json:"keys_dropped,omitzero"`
}

type signerKey struct {
	OrgID     string        `json:"org_id"`
	KeyID     string        `json:"key_id"`
	Alg       sig.Algorithm `json:"alg"`
	PublicKey []byte        `json:"public_key"`
}

// pass records a complete check: every leaf up to Size, by the local clock.
type pass struct {
	Size int64     `json:"size"`
	At   time.Time `json:"at"`
}

type issuedID [issuedBytes]byte

// Monitor owns one state file, which stays locked until Close.
type Monitor struct {
	api       *url.URL
	config    Config
	state     state
	persisted state
	issued    map[issuedID]bool // The index of state.Issued.
	head      tlog.Head
	seen      []tlog.Head // Accepted heads of growing size.
	emit      Sink
	lock      io.Closer
	flagged   bool
	passed    bool

	tree     prefix // The verified leaves below its size.
	single   bool   // The server has no route for leaf ranges.
	reported time.Time

	started  time.Time
	since    time.Time // The first check after the last complete one. Zero if there is none.
	lastPass *pass
	lastBeat time.Time

	raised      map[string]bool // Alarms whose cause is not settled.
	undelivered []Alarm         // Oldest first, one of a name.
	attempted   time.Time       // The last delivery attempt.

	pending       []unwitnessed // Oldest first.
	witnessed     bool
	witnessedSize int64

	now  func() time.Time
	wait func(context.Context, time.Duration) error
}

// resolve checks the pinned key and the selector, and returns the config with
// its origin and domains in normal form and the text that identifies the selector.
func (config Config) resolve() (Config, string, error) {
	if config.OrgID == "" && len(config.Domains) == 0 {
		return config, "", errors.New("monitor requires an organisation ID or domain")
	}
	if len(config.LogPublicKey) > 512 {
		return config, "", errors.New("invalid pinned log key")
	}
	verifier, err := note.NewVerifier(config.LogPublicKey)
	if err != nil {
		return config, "", errors.New("invalid pinned log key")
	}
	if config.Origin == "" {
		config.Origin = verifier.Name()
	}
	if config.Origin != verifier.Name() {
		return config, "", errors.New("monitor origin does not match the pinned log key")
	}
	var selectors []string
	if config.OrgID != "" {
		if !grant.ValidID(config.OrgID) {
			return config, "", errors.New("invalid organisation ID")
		}
		selectors = append(selectors, "org:"+config.OrgID)
	}
	if len(config.Domains) != 0 {
		config.Domains, err = grant.NormalizeDomains(config.Domains)
		if err != nil {
			return config, "", errors.New("invalid or repeated organisation domain")
		}
		slices.Sort(config.Domains)
		for _, domain := range config.Domains {
			selectors = append(selectors, "domain:"+domain)
		}
	}
	return config, strings.Join(selectors, ","), nil
}

// DefaultStateName names a state file after the log, the selector and the place
// where events go, because runs that differ in one of them must not share progress.
func DefaultStateName(config Config, delivery string) (string, error) {
	config, selector, err := config.resolve()
	if err != nil {
		return "", err
	}
	id := sha256.Sum256([]byte(strings.Join([]string{config.LogPublicKey, selector, delivery}, "\n")))
	return fmt.Sprintf("scopex-monitor-%x.json", id[:6]), nil
}

// Open locks and reads the state file. The caller must call Close.
func Open(config Config, emit Sink) (*Monitor, error) {
	api, err := parseEndpoint(config.Server, false)
	if err != nil {
		return nil, err
	}
	if config.StatePath == "" || emit == nil {
		return nil, errors.New("monitor requires a state path and an event sink")
	}
	config, selector, err := config.resolve()
	if err != nil {
		return nil, err
	}
	if len(config.Witnesses.Keys) != 0 || config.Witnesses.Require != 0 {
		if _, err := config.Witnesses.ParseKeys(); err != nil {
			return nil, err
		}
	}
	if config.WitnessGrace == 0 {
		config.WitnessGrace = DefaultWitnessGrace
	}
	if config.WitnessGrace < 0 || config.HeartbeatEvery < 0 {
		return nil, errors.New("monitor durations must not be negative")
	}
	if (config.WebAuthn.RPID == "") != (len(config.WebAuthn.Origins) == 0) {
		return nil, errors.New("checking passkey revocations needs both a relying party ID and an allowed origin")
	}
	path := config.StatePath + lockSuffix
	lock, err := openLocked(path)
	if errors.Is(err, ErrLocked) {
		return nil, fmt.Errorf("%w: %s; let it end first, or give this run a state file of its own", ErrLocked, config.StatePath)
	}
	if err != nil {
		return nil, fmt.Errorf("could not lock the monitor state with %s: %w", path, err)
	}
	m := &Monitor{
		api: api, config: config, emit: emit, lock: lock, started: time.Now(), now: time.Now, wait: sleep,
		state: state{Version: stateVersion, Selector: selector, OrgID: config.OrgID}, head: tlog.Head{Origin: config.Origin},
		raised: make(map[string]bool),
	}
	if err := m.load(); err != nil {
		lock.Close()
		return nil, err
	}
	m.indexIssued()
	return m, nil
}

// Close releases the state file for another process.
func (m *Monitor) Close() error { return m.lock.Close() }

func (m *Monitor) load() error {
	config := m.config
	raw, err := statefile.Read(config.StatePath, maxState)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var loaded state
	if err := canon.Decode(raw, &loaded); err != nil {
		return err
	}
	head, err := tlog.VerifyCheckpoint([]byte(loaded.Checkpoint), config.Origin, config.LogPublicKey)
	if err != nil || loaded.Version < 1 || loaded.Version > stateVersion || loaded.Selector != m.state.Selector ||
		loaded.Cursor < 0 || loaded.Cursor > head.Size || loaded.Replayed < 0 || loaded.Replayed > head.Size ||
		loaded.Rechecked < 0 || loaded.Rechecked > head.Size || len(loaded.Issued)%issuedBytes != 0 || loaded.Stalled < 0 ||
		(config.OrgID != "" && loaded.OrgID != config.OrgID) ||
		(loaded.OrgID != "" && !grant.ValidID(loaded.OrgID)) {
		return errors.New("invalid or unrelated monitor state")
	}
	switch loaded.Version {
	case 1:
		// Version 1 did not record registrations. Keep its checkpoint and read
		// the leaves again for them, without repeating delivered events.
		converted := state{Version: stateVersion, Selector: loaded.Selector, Checkpoint: loaded.Checkpoint, OrgID: loaded.OrgID}
		if loaded.OrgID != "" {
			converted.Replayed = loaded.Cursor // Without an organisation, nothing was delivered.
		}
		loaded = converted
	case 2:
		// Version 2 did not record keys and issued grants.
		loaded.Version, loaded.Rechecked, loaded.Cursor = stateVersion, loaded.Cursor, 0
	}
	m.state, m.persisted, m.head, m.seen, m.lastPass = loaded, loaded, head, []tlog.Head{head}, loaded.LastPass
	return nil
}

func (m *Monitor) indexIssued() {
	m.issued = make(map[issuedID]bool, len(m.state.Issued)/issuedBytes)
	for id := range slices.Chunk(m.state.Issued, issuedBytes) {
		m.issued[issuedID(id)] = true
	}
}

// restore goes back to the saved state after a failed save, so that the
// in-memory cursor stays paired with the record.
func (m *Monitor) restore() {
	m.state = m.persisted
	m.indexIssued()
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

func proofHashes(raw []canon.Digest) []tlog.Hash {
	hashes := make([]tlog.Hash, len(raw))
	for i, hash := range raw {
		hashes[i] = tlog.Hash(hash)
	}
	return hashes
}

// get reads one public document. It waits when the server limits the request
// rate. Evidence for an accepted checkpoint is asked for again after any other
// temporary failure too, and once more if the server then answers for its
// checkpoint: the outage may have ended in between.
func (m *Monitor) get(ctx context.Context, path string, limit int64, query url.Values, evidence bool) ([]byte, error) {
	u := m.api.JoinPath(path)
	u.RawQuery = query.Encode()
	for attempt := 1; ; attempt++ {
		raw, err := fetch(ctx, u, limit)
		if errors.Is(err, ErrCheck) {
			return nil, fmt.Errorf("%w for /%s", err, path)
		}
		if !errors.Is(err, ErrUnavailable) {
			return raw, err
		}
		if attempt > maxAttempts {
			return nil, fmt.Errorf("%w for /%s, although %w", err, path, errAnswering)
		}
		limited := hasStatus(err, http.StatusTooManyRequests)
		if attempt == maxAttempts && evidence {
			if _, down := fetch(ctx, m.api.JoinPath(latestPath), maxHeadResponse); down == nil {
				continue
			}
		}
		if attempt == maxAttempts || (!limited && !evidence) {
			return nil, fmt.Errorf("%w for /%s", err, path)
		}
		delay := time.Second << attempt
		if limited {
			var answer *statusError
			errors.As(err, &answer)
			delay = answer.retryAfter
			m.reported = m.now()
			m.notify("%s; the server limits requests, so the next one follows in %s", m.position(), delay)
		}
		if err := m.wait(ctx, delay); err != nil {
			return nil, err
		}
		m.watch(ctx)
	}
}

// refused handles evidence that was not served. The accepted checkpoint commits
// to it, so a server that answers otherwise is hiding it. A server that is down
// altogether, or a proxy that answers for it, is only a failed check, unless
// each new check ends here.
func (m *Monitor) refused(ctx context.Context, what string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrCheck) {
		return err
	}
	m.state.Stalled++
	if err := m.save(); err != nil {
		m.restore()
		return err
	}
	if m.state.Stalled < stalledPasses && !errors.Is(err, errAnswering) {
		return fmt.Errorf("%w; still missing %s; %s", err, what, m.lastCheck())
	}
	return fmt.Errorf("%w: the server answers for its checkpoint, but keeps refusing %s, which the checkpoint commits to (%v); %s",
		ErrWithheld, what, err, m.lastCheck())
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

const latestPath = "v1/log/checkpoints/latest"

func (m *Monitor) acceptLatest(ctx context.Context) error {
	const path = latestPath
	raw, err := m.get(ctx, path, maxHeadResponse, nil, false)
	if errors.Is(err, ErrUnavailable) {
		return fmt.Errorf("%w; %s", err, m.lastCheck())
	}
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
		if err != nil {
			refusal := m.refused(ctx, fmt.Sprintf("the consistency proof from size %d to %d for the checkpoint %q",
				m.head.Size, head.Size, response.Checkpoint), err)
			if errors.Is(refusal, ErrWithheld) && errors.Is(err, ErrCheck) {
				// Withholding the proof must not look better than a wrong one. It
				// proves no fork, so no conflict file blocks the next run.
				return fmt.Errorf("%w: nothing links the signed checkpoint %s to the saved %s: %v; the checkpoint is %q",
					ErrInconsistent, describe(head), describe(m.head), err, response.Checkpoint)
			}
			return refusal
		}
		if tlog.VerifyConsistency(m.head, head, proof) != nil {
			return m.contradiction("checkpoint fork or invalid consistency proof", response.Checkpoint, head, &proof)
		}
	}
	m.state.Checkpoint = response.Checkpoint
	if err := m.save(); err != nil {
		m.restore()
		return err
	}
	m.head = head
	if n := len(m.seen); n == 0 || head.Size > m.seen[n-1].Size {
		m.seen = append(m.seen, head)
	}
	m.watchWitnesses(response.Checkpoint, head, response.Extras.Cosignatures)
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
	}, true)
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

// Poll verifies the latest signed checkpoint and every new leaf up to its size.
// It does not wait for witnesses; Once and Follow do.
func (m *Monitor) Poll(ctx context.Context) error {
	if err := m.unresolved(); err != nil {
		return err
	}
	if m.since.IsZero() {
		m.since = m.now()
	}
	if err := m.acceptLatest(ctx); err != nil {
		return err
	}
	if err := m.readLeaves(ctx); err != nil {
		return err
	}
	m.state.Stalled = 0
	m.since = time.Time{}
	m.settle(ErrUnavailable)
	m.settle(ErrCheck)
	m.lastPass = &pass{m.head.Size, m.now().UTC().Truncate(time.Second)}
	// Quiet checks need not write the state each time.
	if saved := m.state.LastPass; saved == nil || saved.Size != m.lastPass.Size || m.lastPass.At.Sub(saved.At) >= passBatch {
		m.state.LastPass = m.lastPass
	}
	if err := m.save(); err != nil {
		m.restore()
		return err
	}
	if len(m.config.Domains) != 0 || m.Found() {
		// Earlier leaves are read again only when the registration of the configured
		// ID reveals the domains to watch. Otherwise only the newest head is needed.
		m.seen = m.seen[len(m.seen)-1:]
	}
	if !m.passed {
		m.passed = true
		m.notify("%s", m.summary())
	}
	return m.checkWitnesses(ctx)
}

// process delivers a verified leaf if it concerns a followed organisation, and
// moves the cursor behind it.
func (m *Monitor) process(ctx context.Context, index int64, entry tlog.Entry) error {
	before := m.state
	rechecked := index < m.state.Rechecked
	followed := actionable(entry.Type) && m.follows(entry.OrgID)
	event := Event{Kind: "entry", Origin: m.head.Origin, Index: index, Entry: entry, CoveredBy: m.coverage(index)}
	alert := false
	switch {
	case entry.Type == tlog.OrgRegister && !rechecked:
		var conflict bool
		if alert, conflict = m.register(index, entry); conflict {
			event.Problems = append(event.Problems, ConflictingRegistration)
		}
	case followed:
		event.Problems, event.SignatureUnchecked = m.inspect(entry)
		delivered := rechecked || (entry.OrgID == m.state.OrgID && index < m.state.Replayed)
		alert = !delivered || len(event.Problems) != 0
	}
	if alert {
		if err := m.emit(ctx, event); err != nil {
			m.state = before      // The leaf is processed again on the next attempt.
			m.since = time.Time{} // The receiver holds up this check, not the log.
			return err
		}
		m.explain(event)
	}
	if followed {
		m.record(entry)
	}
	m.state.Cursor++
	m.state.Stalled = 0
	if m.state.Cursor >= m.state.Rechecked {
		m.state.Rechecked = 0
	}
	if len(before.Domains) == 0 && len(m.state.Domains) != 0 && index > 0 {
		// The domains to watch are known only now. Read the earlier leaves
		// again for registrations that relate to them.
		m.state.Replayed = max(m.state.Replayed, index+1)
		m.state.Cursor = 0
		m.state.Keys, m.state.Issued = nil, nil
		m.indexIssued()
	}
	if alert || len(m.state.Orgs) != len(before.Orgs) || m.state.Cursor%cursorBatch == 0 {
		if err := m.save(); err != nil {
			m.restore()
			return err
		}
	}
	return nil
}

// coverage names the first accepted checkpoint that covers a leaf.
func (m *Monitor) coverage(index int64) Coverage {
	for _, head := range m.seen {
		if head.Size > index {
			return Coverage{head.Size, head.Time}
		}
	}
	return Coverage{m.head.Size, m.head.Time}
}

// inspect looks for signs that a grant entry was logged without its signers.
func (m *Monitor) inspect(entry tlog.Entry) (problems []Problem, unchecked bool) {
	switch entry.Type {
	case tlog.GrantIssue:
		if m.issued[issuedID(entry.GrantDigest[:issuedBytes])] {
			return []Problem{GrantIssuedAgain}, false
		}
	case tlog.GrantRevoke:
		envelope := *entry.RevocationSignature
		digest, err := tlog.RevocationDigest(entry.OrgID, entry.GrantDigest, entry.RevokedAt)
		if err != nil {
			return []Problem{RevocationSignatureInvalid}, false
		}
		known := false
		for _, key := range m.state.Keys {
			if key.OrgID != entry.OrgID || key.KeyID != envelope.KeyID || key.Alg != envelope.Alg {
				continue
			}
			known = true
			if key.Alg == sig.WebAuthn && m.config.WebAuthn.RPID == "" {
				return nil, true
			}
			if sig.VerifyRevocation(envelope, key.PublicKey, digest, m.config.WebAuthn) == nil {
				return nil, false
			}
		}
		if !known {
			if slices.ContainsFunc(m.state.Orgs, func(org registration) bool { return org.OrgID == entry.OrgID && org.KeysDropped }) {
				return nil, true
			}
			return []Problem{RevocationKeyUnknown}, false
		}
		return []Problem{RevocationSignatureInvalid}, false
	}
	return nil, false
}

func (m *Monitor) record(entry tlog.Entry) {
	switch entry.Type {
	case tlog.KeyAdd:
		m.state.Keys = append(m.state.Keys, signerKey{entry.OrgID, entry.KeyID, entry.Alg, entry.PublicKey})
		for len(m.state.Keys) > maxKeys {
			m.dropKey()
		}
	case tlog.GrantIssue:
		id := issuedID(entry.GrantDigest[:issuedBytes])
		if m.issued[id] {
			return
		}
		m.issued[id] = true
		m.state.Issued = append(m.state.Issued, id[:]...)
		if len(m.state.Issued) > maxIssued*issuedBytes {
			delete(m.issued, issuedID(m.state.Issued[:issuedBytes]))
			m.state.Issued = m.state.Issued[issuedBytes:]
		}
	}
}

// dropKey removes the oldest key of the organisation with the most keys, so that
// one organisation cannot displace the keys of another. The configured
// organisation loses keys only if it is the only one that has any.
func (m *Monitor) dropKey() {
	counts := make(map[string]int)
	most := m.config.OrgID
	for _, key := range m.state.Keys {
		counts[key.OrgID]++
		if key.OrgID != m.config.OrgID && (most == m.config.OrgID || counts[key.OrgID] > counts[most]) {
			most = key.OrgID
		}
	}
	oldest := slices.IndexFunc(m.state.Keys, func(key signerKey) bool { return key.OrgID == most })
	// The saved state shares these slices, so change copies.
	m.state.Keys = slices.Delete(slices.Clone(m.state.Keys), oldest, oldest+1)
	m.state.Orgs = slices.Clone(m.state.Orgs)
	for i := range m.state.Orgs {
		if org := &m.state.Orgs[i]; org.OrgID == most {
			org.KeysDropped = true
		}
	}
}

// explain names the problems of a delivered event in the status output.
func (m *Monitor) explain(event Event) {
	entry := event.Entry
	for _, problem := range event.Problems {
		m.flagged = true
		switch problem {
		case ConflictingRegistration:
			m.notify("conflicting registration at leaf %d by organisation %s", event.Index, entry.OrgID)
		case RevocationSignatureInvalid:
			m.notify("suspicious grant revocation at leaf %d for organisation %s: its signature does not verify with key %s",
				event.Index, entry.OrgID, entry.RevocationSignature.KeyID)
		case RevocationKeyUnknown:
			m.notify("suspicious grant revocation at leaf %d for organisation %s: no earlier leaf adds its key %s",
				event.Index, entry.OrgID, entry.RevocationSignature.KeyID)
		case GrantIssuedAgain:
			m.notify("suspicious grant at leaf %d for organisation %s: an earlier leaf already issued it", event.Index, entry.OrgID)
		}
	}
	switch {
	case !event.SignatureUnchecked:
	case entry.RevocationSignature.Alg == sig.WebAuthn && m.config.WebAuthn.RPID == "":
		m.notify("the passkey signature of the grant revocation at leaf %d was not checked: no relying party ID and origin are configured", event.Index)
	default:
		m.notify("the signature of the grant revocation at leaf %d was not checked: organisation %s has more keys than the monitor keeps",
			event.Index, entry.OrgID)
	}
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
	m.state.Orgs = append(m.state.Orgs, registration{OrgID: entry.OrgID, Index: index, Domains: matches})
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

// Flagged reports whether this process delivered an event with a problem.
func (m *Monitor) Flagged() bool { return m.flagged }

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
