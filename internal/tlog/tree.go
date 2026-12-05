package tlog

import (
	"errors"

	merkle "golang.org/x/mod/sumdb/tlog"
)

// MaxTreeSize keeps indices exact in RFC 8785 binary64 and prevents index overflow.
const MaxTreeSize int64 = 1 << 52

type Hash = merkle.Hash

// Reader is a consistent view of the leaves and the RFC 6962 stored hashes.
type Reader interface {
	merkle.HashReader
	LeafCount() (int64, error)
	Leaf(index int64) ([]byte, error)
}

// Writer appends the next leaf and its new stored hashes atomically.
// Call Append with a Writer that sees the transaction's pending writes.
type Writer interface {
	Reader
	AppendLeaf(index int64, leaf []byte, hashes []Hash) error
}

type InclusionProof struct {
	Index  int64  `json:"index"`
	Hashes []Hash `json:"hashes"`
}

type ConsistencyProof struct {
	From   int64  `json:"from"`
	To     int64  `json:"to"`
	Hashes []Hash `json:"hashes"`
}

// Append adds a canonical entry and returns its zero-based index.
func Append(w Writer, entry Entry) (int64, error) {
	leaf, err := entry.Canonical()
	if err != nil {
		return 0, err
	}
	n, err := w.LeafCount()
	if err != nil {
		return 0, err
	}
	if n < 0 || n >= MaxTreeSize {
		return 0, errors.New("log size outside supported range")
	}
	hashes, err := merkle.StoredHashes(n, leaf, w)
	if err != nil {
		return 0, err
	}
	if err := w.AppendLeaf(n, leaf, hashes); err != nil {
		return 0, err
	}
	return n, nil
}

// Root returns the tree hash at size, which may be an earlier tree size.
func Root(r Reader, size int64) (Hash, error) {
	if err := checkAvailable(r, size); err != nil {
		return Hash{}, err
	}
	return merkle.TreeHash(size, r)
}

func checkAvailable(r Reader, size int64) error {
	if size < 0 || size > MaxTreeSize {
		return errors.New("invalid requested log size")
	}
	n, err := r.LeafCount()
	if err != nil {
		return err
	}
	if size > n {
		return errors.New("requested tree has not been appended")
	}
	return nil
}

// ProveInclusion builds a record proof at a given tree size.
func ProveInclusion(r Reader, size, index int64) (InclusionProof, error) {
	if index < 0 || index >= size {
		return InclusionProof{}, errors.New("invalid inclusion proof index")
	}
	if err := checkAvailable(r, size); err != nil {
		return InclusionProof{}, err
	}
	hashes, err := merkle.ProveRecord(size, index, r)
	return InclusionProof{Index: index, Hashes: hashes}, err
}

// VerifyInclusion checks an entry against a trusted checkpoint.
func VerifyInclusion(head Head, entry Entry, proof InclusionProof) error {
	if head.Size <= 0 || head.Size > MaxTreeSize || proof.Index < 0 ||
		proof.Index >= head.Size || len(proof.Hashes) > 52 {
		return errors.New("invalid inclusion proof bounds")
	}
	leaf, err := entry.Canonical()
	if err != nil {
		return err
	}
	if err := merkle.CheckRecord(proof.Hashes, head.Size, head.Root, proof.Index, merkle.RecordHash(leaf)); err != nil {
		return errors.New("invalid inclusion proof")
	}
	return nil
}

// ProveConsistency builds a proof that the first from leaves remain unchanged at to.
func ProveConsistency(r Reader, from, to int64) (ConsistencyProof, error) {
	proof := ConsistencyProof{From: from, To: to}
	if from < 0 || from > to {
		return proof, errors.New("invalid consistency proof sizes")
	}
	if err := checkAvailable(r, to); err != nil {
		return proof, err
	}
	if from == 0 || from == to {
		return proof, nil
	}
	hashes, err := merkle.ProveTree(to, from, r)
	proof.Hashes = hashes
	return proof, err
}

// VerifyConsistency checks consistency between two independently trusted heads.
func VerifyConsistency(old, current Head, proof ConsistencyProof) error {
	bad := errors.New("invalid consistency proof")
	if old.Origin == "" || old.Origin != current.Origin || old.Size < 0 || old.Size > current.Size ||
		current.Size > MaxTreeSize || proof.From != old.Size || proof.To != current.Size ||
		len(proof.Hashes) > 53 {
		return bad
	}
	if old.Size == 0 || old.Size == current.Size {
		empty, _ := merkle.TreeHash(0, nil)
		if len(proof.Hashes) != 0 || (old.Size == 0 && old.Root != empty) ||
			(old.Size == current.Size && old.Root != current.Root) {
			return bad
		}
		return nil
	}
	if err := merkle.CheckTree(proof.Hashes, current.Size, current.Root, old.Size, old.Root); err != nil {
		return bad
	}
	return nil
}
