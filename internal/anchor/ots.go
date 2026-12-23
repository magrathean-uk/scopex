// Package anchor adds independent witness and Bitcoin timestamp evidence to Scopex checkpoints.
package anchor

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	//lint:ignore SA1019 Historical OpenTimestamps proofs use this operation; it protects nothing on its own.
	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/sha3"
)

const (
	detachedHeader    = "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"
	pendingTag        = "\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e"
	bitcoinTag        = "\x05\x88\x96\x0d\x73\xd7\x19\x01"
	otsAttestation    = 0x00
	otsFork           = 0xff
	otsSHA1           = 0x02
	otsRIPEMD160      = 0x03
	otsSHA256         = 0x08
	otsKeccak256      = 0x67
	otsAppend         = 0xf0
	otsPrepend        = 0xf1
	otsReverse        = 0xf2
	otsHexlify        = 0xf3
	maxOperationData  = 4096
	maxAttestation    = 8192
	maxProofItems     = 4096
	maxProofDepth     = 256
	maxHeaderLookups  = 16
	MaxTimestampProof = 256 << 10 // The core checkpoint extras limit.
)

var (
	errOTSFormat        = errors.New("invalid OpenTimestamps proof format")
	ErrTimestampPending = errors.New("OpenTimestamps proof is pending Bitcoin attestation")
	// ErrHeaderSource means that a proof could not be checked, not that it is wrong.
	ErrHeaderSource = errors.New("Bitcoin header lookup failed and no other attestation matches")
)

// otsNode represents all the attestations and operations branching from one
// commitment. Messages are computed during parsing, never accepted from the wire.
type otsNode struct {
	message []byte
	items   []otsItem
}

type otsItem struct {
	op      byte
	arg     []byte
	subtree *otsNode

	tag     string
	payload []byte
	height  uint32
	uri     string
}

type otsParser struct {
	data  []byte
	items int
}

func parseDetached(proof []byte, digest [32]byte) (*otsNode, error) {
	if len(proof) > MaxTimestampProof {
		return nil, errOTSFormat
	}
	wire, ok := bytes.CutPrefix(proof, []byte(detachedHeader))
	if !ok || len(wire) <= sha256.Size {
		return nil, errOTSFormat
	}
	if !bytes.Equal(wire[:sha256.Size], digest[:]) {
		return nil, errors.New("OpenTimestamps file digest does not match")
	}
	return parseTimestamp(wire[sha256.Size:], digest[:])
}

func parseTimestamp(wire, message []byte) (*otsNode, error) {
	if len(wire) == 0 || len(wire) > MaxTimestampProof || len(message) == 0 || len(message) > maxOperationData {
		return nil, errOTSFormat
	}
	p := otsParser{data: wire}
	node, err := p.node(bytes.Clone(message), 0)
	if err != nil {
		return nil, err
	}
	if len(p.data) != 0 {
		return nil, errOTSFormat
	}
	return node, nil
}

func (p *otsParser) take(n int) ([]byte, error) {
	if n > len(p.data) {
		return nil, errOTSFormat
	}
	out := p.data[:n]
	p.data = p.data[n:]
	return out, nil
}

func (p *otsParser) varBytes(limit int) ([]byte, error) {
	n, used := binary.Uvarint(p.data)
	if used <= 0 || n > uint64(limit) || len(binary.AppendUvarint(nil, n)) != used {
		return nil, errOTSFormat
	}
	p.data = p.data[used:]
	return p.take(int(n))
}

func (p *otsParser) node(message []byte, depth int) (*otsNode, error) {
	if depth >= maxProofDepth {
		return nil, errOTSFormat
	}
	node := &otsNode{message: message}
	seen := make(map[string]bool)
	for {
		p.items++
		if p.items > maxProofItems {
			return nil, errOTSFormat
		}
		tag, err := p.take(1)
		if err != nil {
			return nil, err
		}
		fork := tag[0] == otsFork
		if fork {
			tag, err = p.take(1)
			if err != nil {
				return nil, err
			}
		}
		var item otsItem
		if tag[0] == otsAttestation {
			item, err = p.attestation()
		} else {
			item, err = p.operation(tag[0], message, depth)
		}
		if err != nil {
			return nil, err
		}
		key := item.identity()
		if seen[key] {
			return nil, errOTSFormat
		}
		seen[key] = true
		node.items = append(node.items, item)
		if !fork {
			return node, nil
		}
	}
}

func (p *otsParser) attestation() (otsItem, error) {
	tag, err := p.take(8)
	if err != nil {
		return otsItem{}, err
	}
	payload, err := p.varBytes(maxAttestation)
	if err != nil {
		return otsItem{}, err
	}
	item := otsItem{tag: string(tag), payload: payload}
	switch item.tag {
	case bitcoinTag:
		height, used := binary.Uvarint(payload)
		if used <= 0 || used != len(payload) || height > math.MaxUint32 || len(binary.AppendUvarint(nil, height)) != used {
			return otsItem{}, errOTSFormat
		}
		item.height = uint32(height)
	case pendingTag:
		sub := otsParser{data: payload}
		raw, err := sub.varBytes(1000)
		if err != nil || len(raw) == 0 || len(sub.data) != 0 {
			return otsItem{}, errOTSFormat
		}
		for _, c := range raw {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '-' || c == '.' || c == '_' || c == '/' || c == ':') {
				return otsItem{}, errOTSFormat
			}
		}
		item.uri = string(raw)
	}
	return item, nil
}

func (p *otsParser) operation(op byte, message []byte, depth int) (otsItem, error) {
	var next, arg []byte
	switch op {
	case otsAppend, otsPrepend:
		var err error
		arg, err = p.varBytes(maxOperationData)
		if err != nil || len(arg) == 0 || len(arg)+len(message) > maxOperationData {
			return otsItem{}, errOTSFormat
		}
		if op == otsAppend {
			next = slices.Concat(message, arg)
		} else {
			next = slices.Concat(arg, message)
		}
	case otsReverse:
		next = bytes.Clone(message)
		slices.Reverse(next)
	case otsHexlify:
		if len(message) > maxOperationData/2 {
			return otsItem{}, errOTSFormat
		}
		next = make([]byte, hex.EncodedLen(len(message)))
		hex.Encode(next, message)
	case otsSHA1:
		hash := sha1.Sum(message)
		next = hash[:]
	case otsRIPEMD160:
		hash := ripemd160.New()
		hash.Write(message)
		next = hash.Sum(nil)
	case otsKeccak256:
		hash := sha3.NewLegacyKeccak256()
		hash.Write(message)
		next = hash.Sum(nil)
	case otsSHA256:
		hash := sha256.Sum256(message)
		next = hash[:]
	default:
		return otsItem{}, errors.New("unsupported OpenTimestamps operation")
	}
	child, err := p.node(next, depth+1)
	return otsItem{op: op, arg: arg, subtree: child}, err
}

func (item otsItem) identity() string {
	if item.subtree != nil {
		return string([]byte{item.op}) + string(item.arg)
	}
	return "\x00" + item.tag + string(item.payload)
}

func (node *otsNode) merge(other *otsNode) {
	index := make(map[string]int, len(node.items))
	for i, item := range node.items {
		index[item.identity()] = i
	}
	for _, item := range other.items {
		if i, ok := index[item.identity()]; ok {
			if item.subtree != nil {
				node.items[i].subtree.merge(item.subtree)
			}
			continue
		}
		node.items = append(node.items, item)
	}
}

func (node *otsNode) encode(out []byte) []byte {
	for i, item := range node.items {
		if i < len(node.items)-1 {
			out = append(out, otsFork)
		}
		out = append(out, item.op)
		if item.subtree != nil {
			if len(item.arg) != 0 {
				out = appendVarBytes(out, item.arg)
			}
			out = item.subtree.encode(out)
		} else {
			out = append(out, item.tag...)
			out = appendVarBytes(out, item.payload)
		}
	}
	return out
}

func appendVarBytes(out, data []byte) []byte {
	out = binary.AppendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

func (node *otsNode) walk(visit func(*otsNode, otsItem) bool) bool {
	for _, item := range node.items {
		if item.subtree != nil {
			if item.subtree.walk(visit) {
				return true
			}
		} else if visit(node, item) {
			return true
		}
	}
	return false
}

// only copies the part of the tree that leads to the attestations keep accepts.
// It returns nil if there is none.
func (node *otsNode) only(keep func(*otsNode, otsItem) bool) *otsNode {
	out := &otsNode{message: node.message}
	for _, item := range node.items {
		if item.subtree != nil {
			item.subtree = item.subtree.only(keep)
			if item.subtree == nil {
				continue
			}
		} else if !keep(node, item) {
			continue
		}
		out.items = append(out.items, item)
	}
	if len(out.items) == 0 {
		return nil
	}
	return out
}

func (node *otsNode) count() int {
	n := len(node.items)
	for _, item := range node.items {
		if item.subtree != nil {
			n += item.subtree.count()
		}
	}
	return n
}

func encodeDetached(node *otsNode, digest [32]byte) ([]byte, error) {
	proof := node.encode(append([]byte(detachedHeader), digest[:]...))
	// Merging individually valid trees can exceed the aggregate limits.
	if _, err := parseDetached(proof, digest); err != nil {
		return nil, err
	}
	return proof, nil
}

// BitcoinHeader is the 80-byte Bitcoin header in consensus serialization order.
type BitcoinHeader [80]byte

func (h BitcoinHeader) MerkleRoot() [32]byte { return [32]byte(h[36:68]) }

func (h BitcoinHeader) Time() time.Time {
	return time.Unix(int64(binary.LittleEndian.Uint32(h[68:72])), 0).UTC()
}

// HeaderSource supplies trusted chain headers by height. The caller chooses the
// chain and confirmation policy. A local header map permits offline verification.
// An error that is ErrTimestampPending means that the block is known but does not
// have enough confirmations yet.
type HeaderSource interface {
	Header(ctx context.Context, height uint32) (BitcoinHeader, error)
}

// TimestampAttestation identifies the matching Bitcoin header and its recorded time.
type TimestampAttestation struct {
	Height uint32    `json:"height"`
	Time   time.Time `json:"time"`
}

// VerifyTimestamp checks a detached SHA-256 proof against an independently
// obtained header. It never calls a calendar or trusts a URL inside a proof.
func VerifyTimestamp(ctx context.Context, proof []byte, digest [32]byte, headers HeaderSource) (TimestampAttestation, error) {
	root, err := parseDetached(proof, digest)
	if err != nil {
		return TimestampAttestation{}, err
	}
	match, err := findBitcoin(ctx, root, headers)
	if err != nil {
		return TimestampAttestation{}, err
	}
	return match.attestation(), nil
}

// AttestedHeights lists the Bitcoin blocks that a detached proof names, without
// checking them. A proof that is still pending names none.
func AttestedHeights(proof []byte, digest [32]byte) ([]uint32, error) {
	root, err := parseDetached(proof, digest)
	if err != nil {
		return nil, err
	}
	var heights []uint32
	root.walk(func(_ *otsNode, item otsItem) bool {
		if item.tag == bitcoinTag && !slices.Contains(heights, item.height) {
			heights = append(heights, item.height)
		}
		return len(heights) == maxHeaderLookups
	})
	slices.Sort(heights)
	return heights, nil
}

// bitcoinMatch is the attestation in a tree that a trusted header confirms.
type bitcoinMatch struct {
	node   *otsNode
	height uint32
	header BitcoinHeader
}

func (m bitcoinMatch) attestation() TimestampAttestation {
	return TimestampAttestation{m.height, m.header.Time()}
}

func (m bitcoinMatch) is(node *otsNode, item otsItem) bool {
	return item.tag == bitcoinTag && node == m.node && item.height == m.height
}

// Header makes the confirmed header a source of its own, so that a proof that
// was put together from it can be checked without another lookup.
func (m bitcoinMatch) Header(_ context.Context, height uint32) (BitcoinHeader, error) {
	if height != m.height {
		return BitcoinHeader{}, errors.New("no confirmed header at that height")
	}
	return m.header, nil
}

func findBitcoin(ctx context.Context, root *otsNode, headers HeaderSource) (bitcoinMatch, error) {
	var match bitcoinMatch
	if headers == nil {
		return match, errors.New("Bitcoin header source is required")
	}
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, 3*requestTimeout)
	defer cancel()
	var lookupErr, unconfirmed error
	cache := make(map[uint32]BitcoinHeader)
	attempted := make(map[uint32]bool)
	var hasBitcoin, hasPending bool
	found := root.walk(func(node *otsNode, item otsItem) bool {
		switch item.tag {
		case pendingTag:
			hasPending = true
		case bitcoinTag:
			hasBitcoin = true
			if len(node.message) != sha256.Size || ctx.Err() != nil {
				return false
			}
			if !attempted[item.height] && len(attempted) < maxHeaderLookups {
				attempted[item.height] = true
				header, err := headers.Header(ctx, item.height)
				switch {
				case err == nil:
					cache[item.height] = header
				case errors.Is(err, ErrTimestampPending):
					unconfirmed = err
				case lookupErr == nil:
					lookupErr = err
				}
			}
			if header, ok := cache[item.height]; ok && header.MerkleRoot() == [32]byte(node.message) {
				match = bitcoinMatch{node, item.height, header}
				return true
			}
		}
		return false
	})
	switch {
	case found:
		return match, nil
	case caller.Err() != nil:
		return match, caller.Err()
	case lookupErr != nil:
		return match, fmt.Errorf("%w: %w", ErrHeaderSource, lookupErr)
	case ctx.Err() != nil:
		return match, ctx.Err()
	case unconfirmed != nil:
		return match, unconfirmed
	case hasBitcoin:
		return match, errors.New("no Bitcoin attestation matches a trusted header")
	case hasPending:
		return match, ErrTimestampPending
	default:
		return match, errors.New("proof has no Bitcoin or pending attestation")
	}
}
