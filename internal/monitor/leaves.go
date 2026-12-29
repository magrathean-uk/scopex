package monitor

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	maxRange      = 256 // Leaves asked for in one request.
	progressEvery = time.Minute
)

// errNoRange means that this server hands out single leaves only.
var errNoRange = errors.New("no leaf ranges")

// prefix holds the subtree hashes that cover the first size leaves, one for
// each bit set in size, the largest subtree first.
type prefix struct {
	size   int64
	hashes []tlog.Hash
}

func (p prefix) with(leaves []tlog.Hash) prefix {
	hashes := slices.Clone(p.hashes)
	for _, hash := range leaves {
		for n := p.size; n&1 == 1; n >>= 1 {
			hash = merkle.NodeHash(hashes[len(hashes)-1], hash)
			hashes = hashes[:len(hashes)-1]
		}
		hashes = append(hashes, hash)
		p.size++
	}
	p.hashes = hashes
	return p
}

// root returns the tree hash of a prefix with at least one leaf.
func (p prefix) root() tlog.Hash {
	last := len(p.hashes) - 1
	hash := p.hashes[last]
	for i := last - 1; i >= 0; i-- {
		hash = merkle.NodeHash(p.hashes[i], hash)
	}
	return hash
}

// leftOf returns the prefix that ends just before the proved leaf. The proof
// holds its hashes, because they are the siblings on the left of the path. The
// caller must have verified the proof at this tree size.
func leftOf(proof tlog.InclusionProof, size int64) prefix {
	result := prefix{size: proof.Index}
	// A proof lists the siblings from the leaf up. Walk down from the root.
	low, width := int64(0), size
	for i := len(proof.Hashes) - 1; i >= 0; i-- {
		half := int64(1)
		for half*2 < width {
			half *= 2
		}
		if proof.Index < low+half {
			width = half
			continue
		}
		result.hashes = append(result.hashes, proof.Hashes[i])
		low, width = low+half, width-half
	}
	return result
}

func (m *Monitor) proves(proof tlog.InclusionProof, leaf tlog.Hash) bool {
	return merkle.CheckRecord(proof.Hashes, m.head.Size, m.head.Root, proof.Index, leaf) == nil
}

type inclusionResponse struct {
	Index  *int64         `json:"index"`
	Hashes []canon.Digest `json:"hashes"`
}

func (m *Monitor) inclusion(ctx context.Context, index int64) (tlog.InclusionProof, error) {
	proof := tlog.InclusionProof{Index: index}
	const path = "v1/log/proofs/inclusion"
	raw, err := m.get(ctx, path, maxPath, url.Values{
		"index": {strconv.FormatInt(index, 10)}, "size": {strconv.FormatInt(m.head.Size, 10)},
	}, true)
	if err != nil {
		return proof, m.refused(ctx, fmt.Sprintf("the inclusion proof of leaf %d at size %d", index, m.head.Size), err)
	}
	var response inclusionResponse
	if err := canon.Decode(raw, &response); err != nil || response.Index == nil || *response.Index != index ||
		response.Hashes == nil || len(response.Hashes) > 52 {
		return proof, malformed(path)
	}
	proof.Hashes = proofHashes(response.Hashes)
	return proof, nil
}

func (m *Monitor) includedEntry(ctx context.Context, index int64) (tlog.Entry, error) {
	path := "v1/log/entries/" + strconv.FormatInt(index, 10)
	raw, err := m.get(ctx, path, maxEntry, nil, true)
	if err != nil {
		return tlog.Entry{}, m.refused(ctx, fmt.Sprintf("leaf %d of %d", index, m.head.Size), err)
	}
	entry, err := tlog.DecodeEntry(raw)
	if err != nil {
		return entry, malformed(path)
	}
	proof, err := m.inclusion(ctx, index)
	if err != nil {
		return entry, err
	}
	if tlog.VerifyInclusion(m.head, entry, proof) != nil {
		return entry, fmt.Errorf("%w: leaf %d fails inclusion", ErrInconsistent, index)
	}
	return entry, nil
}

type rangeResponse struct {
	From     *int64           `json:"from"`
	TreeSize *int64           `json:"tree_size"`
	Entries  []jsontext.Value `json:"entries"`
}

// leafRange reads the next leaves in one request. They are authentic if, with
// the hashes of every leaf before them, they lead to the signed root.
func (m *Monitor) leafRange(ctx context.Context) ([]tlog.Entry, error) {
	const path = "v1/log/entries"
	from := m.state.Cursor
	limit := min(m.head.Size-from, maxRange)
	raw, err := m.get(ctx, path, canon.MaxJSONBytes, url.Values{
		"from": {strconv.FormatInt(from, 10)}, "limit": {strconv.FormatInt(limit, 10)},
	}, true)
	if hasStatus(err, http.StatusNotFound, http.StatusBadRequest) {
		return nil, errNoRange
	}
	if err != nil {
		return nil, m.refused(ctx, fmt.Sprintf("the leaves from %d of %d", from, m.head.Size), err)
	}
	var response rangeResponse
	if err := canon.Decode(raw, &response); err != nil || response.From == nil || *response.From != from ||
		response.TreeSize == nil || len(response.Entries) == 0 || int64(len(response.Entries)) > limit {
		return nil, malformed(path)
	}
	entries := make([]tlog.Entry, len(response.Entries))
	hashes := make([]tlog.Hash, len(response.Entries))
	for i, leaf := range response.Entries {
		if entries[i], err = tlog.DecodeEntry(leaf); err != nil {
			return nil, malformed(path)
		}
		hashes[i] = merkle.RecordHash(leaf)
	}

	end := from + int64(len(entries))
	wrong := fmt.Errorf("%w: leaves %d to %d fail inclusion", ErrInconsistent, from, end-1)
	start := m.tree
	switch {
	case from == 0:
		start = prefix{}
	case start.size != from:
		proof, err := m.inclusion(ctx, from)
		if err != nil {
			return nil, err
		}
		if !m.proves(proof, hashes[0]) {
			return nil, wrong
		}
		start = leftOf(proof, m.head.Size)
	}
	last := len(hashes) - 1
	earlier := start.with(hashes[:last])
	tree := earlier.with(hashes[last:])
	if end == m.head.Size {
		if tree.root() != m.head.Root {
			return nil, wrong
		}
	} else {
		proof, err := m.inclusion(ctx, end-1)
		if err != nil {
			return nil, err
		}
		if !m.proves(proof, hashes[last]) || !slices.Equal(leftOf(proof, m.head.Size).hashes, earlier.hashes) {
			return nil, wrong
		}
	}
	m.tree = tree
	return entries, nil
}

// nextLeaves returns one or more verified leaves from the cursor on.
func (m *Monitor) nextLeaves(ctx context.Context) ([]tlog.Entry, error) {
	if !m.single {
		entries, err := m.leafRange(ctx)
		if !errors.Is(err, errNoRange) {
			return entries, err
		}
		m.single = true
	}
	entry, err := m.includedEntry(ctx, m.state.Cursor)
	if err != nil {
		return nil, err
	}
	return []tlog.Entry{entry}, nil
}

// readLeaves walks every position up to the signed size. That prevents a server
// from quietly omitting matching feed entries.
func (m *Monitor) readLeaves(ctx context.Context) error {
	m.reported = m.now()
	for m.state.Cursor < m.head.Size {
		if err := m.watchQuorum(ctx); err != nil {
			return err
		}
		m.watch(ctx)
		if err := ctx.Err(); err != nil {
			return err
		}
		start := m.state.Cursor
		entries, err := m.nextLeaves(ctx)
		if err != nil {
			return err
		}
		for i, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err // The cursor stays behind the last leaf handled.
			}
			index := start + int64(i)
			if err := m.process(ctx, index, entry); err != nil {
				return err
			}
			if m.state.Cursor != index+1 {
				break // The earlier leaves are read again first.
			}
		}
		if now := m.now(); now.Sub(m.reported) >= progressEvery {
			m.reported = now
			m.notify("%s", m.position())
		}
	}
	return nil
}

func (m *Monitor) position() string {
	return fmt.Sprintf("checked %d of %d leaves", m.state.Cursor, m.head.Size)
}
