package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	otsMedia           = "application/vnd.opentimestamps.v1"
	maxCalendarReply   = 64 << 10
	maxCalendars       = 8
	maxCalendarLookups = 16

	// Each reply to a submission gets the same small share of a proof, so that one
	// calendar cannot use up the lookups or the size that the others need. All
	// shares together fill half a proof, which leaves room for earlier replies
	// and for the upgrade.
	maxReplyPending = maxCalendarLookups / maxCalendars
	maxReplyItems   = maxProofItems / (2 * maxCalendars)
	maxReplyBytes   = MaxTimestampProof / (2 * maxCalendars)
)

// ErrCalendar means that a calendar lookup failed or gave an unusable answer.
var ErrCalendar = errors.New("calendar lookup failed")

// errNoCalendar means that no configured calendar can complete a stored proof.
var errNoCalendar = errors.New("no permitted pending calendar could upgrade the proof")

// DefaultCalendars are directly addressable public calendar endpoints. Keeping
// a fixed allowlist avoids following arbitrary URIs received in pending proofs.
func DefaultCalendars() []string {
	return []string{
		"https://alice.btc.calendar.opentimestamps.org",
		"https://bob.btc.calendar.opentimestamps.org",
	}
}

// CalendarTransport returns raw, detached-header-free timestamp trees.
type CalendarTransport interface {
	Submit(context.Context, string, [32]byte) ([]byte, error)
	Lookup(context.Context, string, []byte) ([]byte, error)
}

type HTTPCalendars struct{}

func (HTTPCalendars) Submit(ctx context.Context, base string, digest [32]byte) ([]byte, error) {
	return calendarRequest(ctx, base, "digest", http.MethodPost, digest[:])
}

func (HTTPCalendars) Lookup(ctx context.Context, base string, commitment []byte) ([]byte, error) {
	if len(commitment) == 0 || len(commitment) > maxOperationData {
		return nil, errors.New("invalid calendar commitment length")
	}
	return calendarRequest(ctx, base, "timestamp/"+hex.EncodeToString(commitment), http.MethodGet, nil)
}

func calendarRequest(ctx context.Context, base, path, method string, input []byte) ([]byte, error) {
	u, err := endpoint(base)
	if err != nil {
		return nil, err
	}
	var media string
	if method == http.MethodPost {
		media = "application/octet-stream"
	}
	data, status, _, err := httpRequest(ctx, method, u.JoinPath(path).String(), input, otsMedia, media, maxCalendarReply)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && method == http.MethodGet {
		return nil, ErrTimestampPending
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("calendar returned HTTP %d", status)
	}
	return data, nil
}

type TimestampClient struct {
	calendars []string
	allowed   map[string]string
	transport CalendarTransport
}

// NewTimestampClient uses submission URLs and optional upgrade-only aliases.
// Add an alias explicitly when a submitting calendar returns a different URI.
func NewTimestampClient(calendars, aliases []string, transport CalendarTransport) (*TimestampClient, error) {
	if transport == nil || len(calendars) == 0 || len(calendars)+len(aliases) > maxCalendars {
		return nil, errors.New("timestamp client requires a bounded calendar list and transport")
	}
	c := &TimestampClient{allowed: make(map[string]string), transport: transport}
	for i, raw := range slices.Concat(calendars, aliases) {
		u, err := endpoint(raw)
		if err != nil {
			return nil, err
		}
		base := strings.TrimRight(u.String(), "/")
		if _, duplicate := c.allowed[base]; duplicate {
			return nil, errors.New("duplicate calendar URL")
		}
		c.allowed[base] = base
		if i < len(calendars) {
			c.calendars = append(c.calendars, base)
		}
	}
	return c, nil
}

// Submit sends exactly the checkpoint digest to configured calendars and
// returns a detached proof. Pending attestations carry no trusted timestamp. A
// Bitcoin attestation is kept only if it verifies now.
func (c *TimestampClient) Submit(ctx context.Context, digest [32]byte, headers HeaderSource) ([]byte, error) {
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	type response struct {
		index int
		proof []byte
	}
	responses := make(chan response, len(c.calendars))
	for i, base := range c.calendars {
		go func() {
			raw, err := c.transport.Submit(ctx, base, digest)
			if err != nil || len(raw) > maxCalendarReply {
				raw = nil
			}
			responses <- response{i, raw}
		}()
	}
	replies := make([][]byte, len(c.calendars))
receive:
	for range c.calendars {
		select {
		case reply := <-responses:
			replies[reply.index] = reply.proof
		case <-ctx.Done():
			// Use any valid responses that arrived before the budget expired.
			break receive
		}
	}
	for len(responses) > 0 {
		reply := <-responses
		replies[reply.index] = reply.proof
	}
	var root *otsNode
	var failures []error
	for _, raw := range replies {
		part, err := parseTimestamp(raw, digest[:])
		if err != nil {
			continue
		}
		part, err = c.usable(caller, part, headers)
		switch {
		case part == nil:
			if err != nil {
				failures = append(failures, err)
			}
		case root == nil:
			root = part
		default:
			root.merge(part)
		}
	}
	if err := caller.Err(); err != nil {
		return nil, err
	}
	if root == nil {
		return nil, errors.Join(append([]error{errors.New("no calendar returned a usable OpenTimestamps proof")}, failures...)...)
	}
	return encodeDetached(root, digest)
}

// usable reduces one calendar's reply to what it may add to a proof, within its
// share. The error says why a Bitcoin attestation in it was not kept.
func (c *TimestampClient) usable(ctx context.Context, reply *otsNode, headers HeaderSource) (*otsNode, error) {
	match, err := findBitcoin(ctx, reply, headers)
	reply = reply.only(c.pending(maxReplyPending, match))
	if reply != nil && (reply.count() > maxReplyItems || len(reply.encode(nil)) > maxReplyBytes) {
		return nil, errors.New("a calendar reply exceeds its share of the proof")
	}
	if reply == nil && errors.Is(err, ErrTimestampPending) {
		// Nothing is kept, so the caller must not take this for a pending proof.
		err = errors.New("a calendar reply names no configured calendar and no confirmed block")
	}
	return reply, err
}

// pending selects the confirmed attestation, if any, and up to limit pending
// attestations of configured calendars.
func (c *TimestampClient) pending(limit int, match bitcoinMatch) func(*otsNode, otsItem) bool {
	return func(node *otsNode, item otsItem) bool {
		if match.is(node, item) {
			return true
		}
		if c.calendarFor(item) == "" || limit == 0 {
			return false
		}
		limit--
		return true
	}
}

// Resubmit asks the configured calendars for a new proof and adds the pending
// commitments of the old one to it, as many as Upgrade looks up in one run.
func (c *TimestampClient) Resubmit(ctx context.Context, old []byte, digest [32]byte, headers HeaderSource) ([]byte, error) {
	proof, err := c.Submit(ctx, digest, headers)
	if err != nil {
		return nil, err
	}
	root, err := parseDetached(proof, digest)
	if err != nil {
		return nil, err
	}
	previous, err := parseDetached(old, digest)
	if err != nil {
		return proof, nil // An unreadable proof is replaced.
	}
	room := maxCalendarLookups
	root.walk(func(_ *otsNode, item otsItem) bool {
		if item.tag == pendingTag {
			room--
		}
		return false
	})
	if previous = previous.only(c.pending(room, bitcoinMatch{})); previous != nil {
		root.merge(previous)
	}
	merged, err := encodeDetached(root, digest)
	if err != nil {
		return proof, nil // Too large together. The new commitments are complete without the old ones.
	}
	return merged, nil
}

// Upgrade obtains candidate extensions from configured URLs only. An extension
// is accepted only after it proves a path to a trusted Bitcoin header. The new
// proof keeps that path and the pending commitments, and nothing else. It returns
// ErrTimestampPending only if a calendar still has the commitment waiting and no
// header lookup failed, joined with ErrCalendar for each other calendar that
// failed. Otherwise the error joins what went wrong.
func (c *TimestampClient) Upgrade(ctx context.Context, proof []byte, digest [32]byte, headers HeaderSource) ([]byte, TimestampAttestation, error) {
	if headers == nil {
		return nil, TimestampAttestation{}, errors.New("Bitcoin header source is required")
	}
	root, err := parseDetached(proof, digest)
	if err != nil {
		return nil, TimestampAttestation{}, err
	}
	match, err := findBitcoin(ctx, root, headers)
	root = root.only(c.pending(maxCalendarLookups, match))
	if err == nil {
		return confirmedProof(ctx, root, digest, match)
	}
	var failures []error
	var waiting bool
	headerFailed := errors.Is(err, ErrHeaderSource)
	if headerFailed {
		failures = append(failures, err)
	}
	type pending struct {
		node *otsNode
		base string
	}
	var jobs []pending
	seen := make(map[string]bool)
	if root != nil {
		root.walk(func(node *otsNode, item otsItem) bool {
			base := c.calendarFor(item)
			key := base + "\x00" + string(node.message)
			if !seen[key] {
				seen[key] = true
				jobs = append(jobs, pending{node, base})
			}
			return false
		})
	}
	// Every lookup has a time limit of its own. A common one would let a slow
	// calendar use up the time of the next.
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		attempt, stop := context.WithTimeout(ctx, requestTimeout)
		raw, err := c.transport.Lookup(attempt, job.base, bytes.Clone(job.node.message))
		stop()
		if errors.Is(err, ErrTimestampPending) {
			waiting = true
			continue
		}
		if err == nil && len(raw) > maxCalendarReply {
			err = errors.New("calendar reply exceeds its size limit")
		}
		var part *otsNode
		if err == nil {
			part, err = parseTimestamp(raw, job.node.message)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%w: %w", ErrCalendar, err))
			continue
		}
		match, err := findBitcoin(ctx, part, headers)
		switch {
		case errors.Is(err, ErrTimestampPending):
			waiting = true
			continue
		case errors.Is(err, ErrHeaderSource):
			headerFailed = true
			failures = append(failures, err)
			continue
		case err != nil:
			failures = append(failures, fmt.Errorf("%w: %w", ErrCalendar, err))
			continue
		}
		// Merge into a copy of the node. If the joined path is too deep to be
		// stored, the tree must be as before for the next calendar.
		before := job.node.items
		job.node.items = job.node.only(func(*otsNode, otsItem) bool { return true }).items
		job.node.merge(part.only(match.is))
		upgraded, attestation, err := confirmedProof(ctx, root, digest, match)
		if err == nil {
			return upgraded, attestation, nil
		}
		job.node.items = before
		failures = append(failures, fmt.Errorf("%w: %w", ErrCalendar, err))
	}
	if err := ctx.Err(); err != nil {
		return nil, TimestampAttestation{}, errors.Join(append(failures, err)...)
	}
	if waiting && !headerFailed {
		return nil, TimestampAttestation{}, errors.Join(append(failures, ErrTimestampPending)...)
	}
	if len(jobs) == 0 {
		failures = append(failures, errNoCalendar)
	}
	return nil, TimestampAttestation{}, errors.Join(failures...)
}

// confirmedProof encodes a tree whose only Bitcoin attestation is the confirmed
// one, and checks the exact bytes that will be stored.
func confirmedProof(ctx context.Context, root *otsNode, digest [32]byte, match bitcoinMatch) ([]byte, TimestampAttestation, error) {
	proof, err := encodeDetached(root, digest)
	if err != nil {
		// Too large together. The confirmed path is complete without the pending ones.
		root = root.only(func(_ *otsNode, item otsItem) bool { return item.tag == bitcoinTag })
		if proof, err = encodeDetached(root, digest); err != nil {
			return nil, TimestampAttestation{}, err
		}
	}
	attestation, err := VerifyTimestamp(ctx, proof, digest, match)
	if err != nil {
		return nil, TimestampAttestation{}, err
	}
	return proof, attestation, nil
}

// Resolve pending URIs to the configured copy of an endpoint, never to a
// network destination provided only by a proof.
func (c *TimestampClient) calendarFor(item otsItem) string {
	if item.tag != pendingTag {
		return ""
	}
	return c.allowed[strings.TrimRight(item.uri, "/")]
}

// DefaultConfirmations is the usual depth at which a Bitcoin block is taken as final.
const DefaultConfirmations = 6

// The real chain has been far above this difficulty since the block at
// recentHeight, which was mined before recentTime. A header that claims to be
// newer than either must meet it, so that an invented one costs real work. The
// claimed height alone would not do: it is not part of the header.
const (
	recentHeight      = 800_000
	recentTime        = 1_690_848_000 // 1 August 2023.
	minimumDifficulty = 10_000_000_000_000
)

// easiestTarget is the target of difficulty 1, the limit for every block.
var easiestTarget = new(big.Int).Lsh(big.NewInt(0xffff), 208)

// ExplorerHeaders looks up heights in a configured Esplora-compatible Bitcoin
// explorer. It checks the proof of work of each header itself and requires the
// configured depth. The current height and the choice of chain depend on the
// explorer.
type ExplorerHeaders struct {
	base *url.URL

	// Confirmations is how many blocks, counting the block itself, must be on the
	// chain before its header is used. NewExplorerHeaders sets the default.
	Confirmations uint32
}

func NewExplorerHeaders(base string) (*ExplorerHeaders, error) {
	u, err := endpoint(base)
	if err != nil {
		return nil, err
	}
	return &ExplorerHeaders{u, DefaultConfirmations}, nil
}

func (e *ExplorerHeaders) Header(ctx context.Context, height uint32) (BitcoinHeader, error) {
	var header BitcoinHeader
	latest, err := e.get(ctx, "blocks/tip/height", 16)
	if err != nil {
		return header, err
	}
	tip, err := strconv.ParseUint(latest, 10, 32)
	if err != nil {
		return header, errors.New("invalid current Bitcoin block height")
	}
	if uint64(height) > tip {
		return header, errors.New("the Bitcoin block is not on the explorer's chain")
	}
	if depth := tip - uint64(height) + 1; depth < uint64(e.Confirmations) {
		return header, fmt.Errorf("%w: block %d has %d of %d confirmations", ErrTimestampPending, height, depth, e.Confirmations)
	}
	id, err := e.get(ctx, fmt.Sprintf("block-height/%d", height), 80)
	if err != nil {
		return header, err
	}
	hash, err := hex.DecodeString(id)
	if err != nil || len(hash) != sha256.Size {
		return header, errors.New("invalid Bitcoin block identifier")
	}
	data, err := e.get(ctx, "block/"+hex.EncodeToString(hash)+"/header", 176)
	if err != nil {
		return header, err
	}
	raw, err := hex.DecodeString(data)
	if err != nil || len(raw) != len(header) {
		return header, errors.New("invalid Bitcoin header")
	}
	sum := sha256.Sum256(raw)
	sum = sha256.Sum256(sum[:])
	slices.Reverse(sum[:]) // Explorer block identifiers are display order.
	if !bytes.Equal(sum[:], hash) {
		return header, errors.New("Bitcoin header does not match returned block identifier")
	}
	if err := checkWork(BitcoinHeader(raw), sum, height); err != nil {
		return header, err
	}
	return BitcoinHeader(raw), nil
}

// checkWork compares a header's hash, in display order, with the target that the
// header states, and that target with the least difficulty its age allows.
func checkWork(header BitcoinHeader, hash [32]byte, height uint32) error {
	bits := binary.LittleEndian.Uint32(header[72:76])
	target := big.NewInt(int64(bits & 0x7fffff))
	if exponent := uint(bits >> 24); exponent > 3 {
		target.Lsh(target, 8*(exponent-3))
	} else {
		target.Rsh(target, 8*(3-exponent))
	}
	limit := easiestTarget
	if height >= recentHeight || header.Time().Unix() >= recentTime {
		limit = new(big.Int).Div(easiestTarget, big.NewInt(minimumDifficulty))
	}
	if bits&0x800000 != 0 || target.Cmp(limit) > 0 {
		return errors.New("Bitcoin header is below the least difficulty for its height and time")
	}
	if new(big.Int).SetBytes(hash[:]).Cmp(target) > 0 {
		return errors.New("Bitcoin header does not have the proof of work it states")
	}
	return nil
}

func (e *ExplorerHeaders) get(ctx context.Context, path string, limit int64) (string, error) {
	data, status, _, err := httpRequest(ctx, http.MethodGet, e.base.JoinPath(path).String(), nil, "text/plain", "", limit)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("Bitcoin explorer returned HTTP %d", status)
	}
	return strings.TrimSpace(string(data)), nil
}
