package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	otsMedia           = "application/vnd.opentimestamps.v1"
	maxCalendarReply   = 64 << 10
	maxCalendars       = 8
	maxCalendarLookups = 16
)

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
// returns a detached proof. Pending attestations carry no trusted timestamp.
func (c *TimestampClient) Submit(ctx context.Context, digest [32]byte) ([]byte, error) {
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
	var proof []byte
	for _, raw := range replies {
		part, err := parseTimestamp(raw, digest[:])
		if err != nil || !part.walk(func(_ *otsNode, item otsItem) bool {
			return item.tag == bitcoinTag || c.calendarFor(item) != ""
		}) {
			continue
		}
		root := part
		if len(proof) != 0 {
			root, _ = parseDetached(proof, digest)
			root.merge(part)
		}
		if combined, err := encodeDetached(root, digest); err == nil {
			proof = combined
		}
	}
	if len(proof) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("no calendar returned a usable OpenTimestamps proof")
	}
	return proof, nil
}

// Upgrade obtains candidate extensions from configured URLs only. An extension
// is accepted only after it proves a path to a trusted Bitcoin header.
func (c *TimestampClient) Upgrade(ctx context.Context, proof []byte, digest [32]byte, headers HeaderSource) ([]byte, TimestampAttestation, error) {
	if headers == nil {
		return nil, TimestampAttestation{}, errors.New("Bitcoin header source is required")
	}
	root, err := parseDetached(proof, digest)
	if err != nil {
		return nil, TimestampAttestation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*requestTimeout)
	defer cancel()
	if attestation, err := verifyBitcoin(ctx, root, headers); err == nil {
		return bytes.Clone(proof), attestation, nil
	}
	type pending struct {
		node *otsNode
		base string
	}
	var jobs []pending
	seen := make(map[string]bool)
	root.walk(func(node *otsNode, item otsItem) bool {
		if base := c.calendarFor(item); base != "" {
			key := base + "\x00" + string(node.message)
			if !seen[key] {
				seen[key] = true
				jobs = append(jobs, pending{node, base})
			}
		}
		return len(jobs) == maxCalendarLookups
	})
	for _, job := range jobs {
		if err := ctx.Err(); err != nil {
			return nil, TimestampAttestation{}, err
		}
		attempt, stop := context.WithTimeout(ctx, requestTimeout)
		raw, err := c.transport.Lookup(attempt, job.base, bytes.Clone(job.node.message))
		stop()
		if err != nil || len(raw) > maxCalendarReply {
			continue
		}
		part, err := parseTimestamp(raw, job.node.message)
		if err != nil {
			continue
		}
		attestation, err := verifyBitcoin(ctx, part, headers)
		if err != nil {
			continue
		}
		job.node.merge(part)
		upgraded, err := encodeDetached(root, digest)
		if err != nil {
			return nil, TimestampAttestation{}, err
		}
		return upgraded, attestation, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, TimestampAttestation{}, err
	}
	if len(jobs) == 0 {
		return nil, TimestampAttestation{}, errors.New("no permitted pending calendar could upgrade the proof")
	}
	return nil, TimestampAttestation{}, ErrTimestampPending
}

// Resolve pending URIs to the configured copy of an endpoint, never to a
// network destination provided only by a proof.
func (c *TimestampClient) calendarFor(item otsItem) string {
	if item.tag != pendingTag {
		return ""
	}
	return c.allowed[strings.TrimRight(item.uri, "/")]
}

// ExplorerHeaders looks up heights in a configured Esplora-compatible Bitcoin
// explorer. Its response hashes are checked, but chain selection and depth
// depend on the configured explorer.
type ExplorerHeaders struct{ base *url.URL }

func NewExplorerHeaders(base string) (*ExplorerHeaders, error) {
	u, err := endpoint(base)
	if err != nil {
		return nil, err
	}
	return &ExplorerHeaders{u}, nil
}

func (e *ExplorerHeaders) Header(ctx context.Context, height uint32) (BitcoinHeader, error) {
	var header BitcoinHeader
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
	return BitcoinHeader(raw), nil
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
