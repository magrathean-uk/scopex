// Package logsign signs the checkpoints of a log. Every program that holds the
// log key signs through it, so that one set of rules decides what may be signed.
package logsign

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

var (
	ErrKeyMismatch  = errors.New("the log key or origin does not belong to this log")
	ErrHeadMismatch = errors.New("the stored log does not match its newest signed checkpoint")
	ErrClockBehind  = errors.New("the clock is behind the newest signed checkpoint")
	ErrRolledBack   = errors.New("the stored log is older than the last recorded head, or is another log")
)

// maxClockLead is how far the newest checkpoint may be ahead of the clock.
// Verifiers refuse a checkpoint from further in the future, so signing past it
// would only hand out bundles that nobody accepts.
const maxClockLead = 5 * time.Minute

// Signer holds the log key.
type Signer struct {
	origin, private, public string
}

func New(origin, signerKey string) (*Signer, error) {
	public, err := tlog.VerifierKey(signerKey)
	if err != nil {
		return nil, err
	}
	signer, err := note.NewSigner(signerKey)
	if err != nil {
		return nil, errors.New("invalid log signing key")
	}
	if signer.Name() != origin {
		return nil, fmt.Errorf("%w: the key was made for another origin", ErrKeyMismatch)
	}
	return &Signer{origin: origin, private: signerKey, public: public}, nil
}

func (s *Signer) Origin() string { return s.origin }

// VerifierKey is the public key that verifiers pin.
func (s *Signer) VerifierKey() string { return s.public }

// SignerKey returns the private key, for the signed absence note only.
func (s *Signer) SignerKey() string { return s.private }

// CheckHead returns the newest saved checkpoint after checking its signature and
// that it covers exactly the stored tree. Without it, a leaf or a hash written
// past this package would be signed as if it were genuine. A log without a
// checkpoint is store.ErrNotFound.
//
// It reads only the few hashes that make up the root, so that it can run before
// every signature. The store covers more as records are read: each leaf must match
// its own hash, and the leaves that a write relies on must be in the signed tree.
// A changed leaf or hash that nothing reads, and a row that no longer shows a
// revocation, are found by Audit alone.
func (s *Signer) CheckHead(r store.Reader) (store.Checkpoint, error) {
	cp, err := s.latest(r)
	if err != nil {
		return store.Checkpoint{}, err
	}
	size, root, err := tree(r)
	if err != nil {
		return store.Checkpoint{}, err
	}
	if size > cp.Head.Size {
		return store.Checkpoint{}, fmt.Errorf("%w: entries were added without a checkpoint; if you added them, run scopex log checkpoint", ErrHeadMismatch)
	}
	if size != cp.Head.Size || root != cp.Head.Root {
		return store.Checkpoint{}, ErrHeadMismatch
	}
	return cp, nil
}

// Append runs change in the caller's transaction and signs and saves the
// checkpoint that covers it. If it fails, the caller must abort the transaction.
func (s *Signer) Append(w store.Writer, now time.Time, change func(store.Writer) error) (store.Checkpoint, error) {
	old, err := s.CheckHead(w)
	if errors.Is(err, store.ErrNotFound) {
		size, err := w.LeafCount()
		if err != nil {
			return store.Checkpoint{}, err
		}
		if size != 0 {
			return store.Checkpoint{}, fmt.Errorf("%w: it has entries and no checkpoint; run scopex log checkpoint first", ErrHeadMismatch)
		}
	} else if err != nil {
		return store.Checkpoint{}, err
	}
	if err := change(w); err != nil {
		return store.Checkpoint{}, err
	}
	return s.advance(w, old, now)
}

// Publish signs and saves a checkpoint for entries that were added without one.
// It returns the saved checkpoint if there are none: a second note for the same
// tree would take the place of the one that witnesses and timestamps cover.
func (s *Signer) Publish(w store.Writer, now time.Time) (store.Checkpoint, error) {
	old, err := s.latest(w)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.Checkpoint{}, err
	}
	return s.advance(w, old, now)
}

// Fresh signs the checked head again with the current time, for a status answer.
// It is not saved.
func (s *Signer) Fresh(r store.Reader, now time.Time) (store.Checkpoint, error) {
	old, err := s.CheckHead(r)
	if err != nil {
		return store.Checkpoint{}, err
	}
	return s.sign(r, old, now)
}

func (s *Signer) latest(r store.Reader) (store.Checkpoint, error) {
	cp, err := r.LatestCheckpoint()
	if err != nil {
		return store.Checkpoint{}, err
	}
	cp.Head, err = tlog.VerifyCheckpoint(cp.Signed, s.origin, s.public)
	if err != nil {
		return store.Checkpoint{}, fmt.Errorf("%w: its newest checkpoint does not verify with them", ErrKeyMismatch)
	}
	return cp, nil
}

// advance signs and saves the stored tree as the successor of old. A zero old
// stands for a log that has no checkpoint yet.
func (s *Signer) advance(w store.Writer, old store.Checkpoint, now time.Time) (store.Checkpoint, error) {
	if len(old.Signed) != 0 {
		size, root, err := tree(w)
		if err != nil {
			return store.Checkpoint{}, err
		}
		if size < old.Head.Size || (size == old.Head.Size && root != old.Head.Root) {
			return store.Checkpoint{}, ErrHeadMismatch
		}
		if size == old.Head.Size {
			return old, nil
		}
	}
	cp, err := s.sign(w, old, now)
	if err != nil {
		return store.Checkpoint{}, err
	}
	return cp, w.SaveCheckpoint(cp.Signed, cp.Extras)
}

// sign makes a checkpoint of the stored tree, which must extend old.
func (s *Signer) sign(r store.Reader, old store.Checkpoint, now time.Time) (store.Checkpoint, error) {
	at := now.UTC()
	if len(old.Signed) != 0 {
		if lead := old.Head.Time.Sub(at); lead > maxClockLead {
			return store.Checkpoint{}, fmt.Errorf("%w by %s; correct the system time", ErrClockBehind, lead.Round(time.Second))
		}
		// The time of a log never goes back.
		if at.Before(old.Head.Time) {
			at = old.Head.Time
		}
	}
	var cp store.Checkpoint
	var err error
	cp.Head, cp.Signed, err = tlog.NewCheckpoint(r, s.origin, s.private, at)
	if err != nil {
		return store.Checkpoint{}, damaged(err)
	}
	if len(old.Signed) != 0 {
		if err := extends(r, old.Head, cp.Head, ErrHeadMismatch); err != nil {
			return store.Checkpoint{}, err
		}
	}
	return cp, nil
}

func tree(r store.Reader) (int64, tlog.Hash, error) {
	size, err := r.LeafCount()
	if err != nil {
		return 0, tlog.Hash{}, err
	}
	root, err := tlog.Root(r, size)
	return size, root, damaged(err)
}

// damaged keeps a missing tree hash apart from a log without a checkpoint.
func damaged(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w: a tree hash is missing", ErrHeadMismatch)
	}
	return err
}

// extends proves that the stored tree at the current head continues the old one.
func extends(r store.Reader, old, current tlog.Head, mismatch error) error {
	proof, err := tlog.ProveConsistency(r, old.Size, current.Size)
	if err != nil {
		return damaged(err)
	}
	if tlog.VerifyConsistency(old, current, proof) != nil {
		return mismatch
	}
	return nil
}
