package anchor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// Clock controls the anchorer's retry scheduling.
type Clock interface {
	Wait(context.Context, time.Duration) error
}

// WallClock waits for a real timer or context cancellation.
type WallClock struct{}

func (WallClock) Wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type AnchorConfig struct {
	Timestamps *TimestampClient
	Headers    HeaderSource
	// ProgressPath belongs to one running anchorer per log. Proofs themselves
	// are stored in the log database. This file pins the in-flight checkpoint.
	ProgressPath string
	Interval     time.Duration
	RetryMin     time.Duration
	RetryMax     time.Duration
	Report       func(error)
}

type anchorProgress struct {
	Version int          `json:"v"`
	Size    int64        `json:"size"`
	Digest  canon.Digest `json:"digest"`
}

func (c AnchorConfig) validate() error {
	if c.Timestamps == nil || c.Headers == nil || c.ProgressPath == "" {
		return errors.New("anchor requires calendars, a Bitcoin header source and a progress path")
	}
	return nil
}

// RunAnchorer anchors checkpoints in the background. It resumes the selected
// checkpoint after restarts and backs off on errors or pending calendar proofs.
func RunAnchorer(ctx context.Context, s store.Store, clock Clock, config AnchorConfig) error {
	if err := config.validate(); err != nil {
		return err
	}
	if s == nil || clock == nil || config.Interval <= 0 || config.RetryMin <= 0 || config.RetryMax < config.RetryMin {
		return errors.New("invalid anchor store, clock or retry intervals")
	}
	backoff := config.RetryMin
	for ctx.Err() == nil {
		delay := config.Interval
		if err := AnchorOnce(ctx, s, config); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if config.Report != nil {
				config.Report(err)
			}
			delay = backoff
			backoff += min(backoff, config.RetryMax-backoff)
		} else {
			backoff = config.RetryMin
		}
		if err := clock.Wait(ctx, delay); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// AnchorOnce submits the current checkpoint or upgrades one previously
// submitted. A pending proof is committed before ErrTimestampPending is returned.
func AnchorOnce(ctx context.Context, s store.Store, config AnchorConfig) error {
	if err := config.validate(); err != nil {
		return err
	}
	if s == nil {
		return errors.New("anchor requires a log store")
	}
	cp, err := selectCheckpoint(ctx, s, config.ProgressPath)
	if err != nil {
		return err
	}
	digest := canon.Sum(cp.Signed)
	old := cp.Extras.TimestampProof
	if len(old) == 0 {
		proof, err := config.Timestamps.Submit(ctx, digest)
		if err != nil {
			return err
		}
		root, err := parseDetached(proof, digest)
		if err != nil {
			return err
		}
		pending := root.walk(func(_ *otsNode, item otsItem) bool {
			return config.Timestamps.calendarFor(item) != ""
		})
		if !pending {
			// A calendar may already have a Bitcoin proof for this digest.
			// Without a pending path, retain it only if it verifies now.
			if _, err := verifyBitcoin(ctx, root, config.Headers); err != nil {
				return err
			}
		}
		if err := saveTimestamp(ctx, s, cp, proof); err != nil {
			return err
		}
		if pending {
			return ErrTimestampPending
		}
		return statefile.Replace(config.ProgressPath, []byte("null\n"))
	}
	upgraded, _, err := config.Timestamps.Upgrade(ctx, old, digest, config.Headers)
	if err != nil {
		return err
	}
	if !bytes.Equal(upgraded, old) {
		if err := saveTimestamp(ctx, s, cp, upgraded); err != nil {
			return err
		}
	}
	return statefile.Replace(config.ProgressPath, []byte("null\n"))
}

func selectCheckpoint(ctx context.Context, s store.Store, path string) (store.Checkpoint, error) {
	raw, err := statefile.Read(path, 512)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return store.Checkpoint{}, err
	}
	var state *anchorProgress
	if err == nil {
		if err := canon.Decode(raw, &state); err != nil {
			return store.Checkpoint{}, err
		}
		if state != nil && (state.Version != 1 || state.Size < 0 || state.Size > tlog.MaxTreeSize || state.Digest == (canon.Digest{})) {
			return store.Checkpoint{}, errors.New("invalid anchor progress state")
		}
	}

	var cp store.Checkpoint
	var resume bool
	err = s.View(ctx, func(r store.Reader) error {
		if state != nil {
			saved, err := r.Checkpoint(state.Size)
			switch {
			case err == nil && canon.Sum(saved.Signed) == state.Digest:
				cp = saved
				resume = true
				return nil
			case err != nil && !errors.Is(err, store.ErrNotFound):
				return err
			}
			// The core can publish a different signed note at the same size.
			// The store's size lookup can no longer address the superseded note.
		}
		var err error
		cp, err = r.LatestCheckpoint()
		return err
	})
	if err != nil || resume {
		return cp, err
	}
	data, err := canon.Marshal(anchorProgress{1, cp.Head.Size, canon.Sum(cp.Signed)})
	if err != nil {
		return store.Checkpoint{}, err
	}
	return cp, statefile.Replace(path, data)
}

func saveTimestamp(ctx context.Context, s store.Store, previous store.Checkpoint, proof []byte) error {
	return s.Update(ctx, func(w store.Writer) error {
		current, err := w.Checkpoint(previous.Head.Size)
		if err != nil {
			return err
		}
		if !bytes.Equal(current.Signed, previous.Signed) || !bytes.Equal(current.Extras.TimestampProof, previous.Extras.TimestampProof) {
			return store.ErrConflict
		}
		current.Extras.TimestampProof = proof
		return w.SaveCheckpoint(current.Signed, current.Extras)
	})
}

// AttachCosignatures collects witness evidence for an existing checkpoint and
// updates its extras without overwriting timestamps written concurrently.
func AttachCosignatures(ctx context.Context, s store.Store, cp store.Checkpoint, witnesses *WitnessClient) (tlog.Extras, error) {
	if s == nil || witnesses == nil {
		return tlog.Extras{}, errors.New("cosigning requires a log store and witness client")
	}
	collected, quorumErr := witnesses.Augment(ctx, cp.Signed)
	if len(collected.Cosignatures) == 0 {
		return collected, quorumErr
	}
	err := s.Update(ctx, func(w store.Writer) error {
		current, err := w.Checkpoint(cp.Head.Size)
		if err != nil {
			return err
		}
		if !bytes.Equal(current.Signed, cp.Signed) {
			return store.ErrConflict
		}
		current.Extras.Cosignatures = mergeWitnessLines(collected.Cosignatures, current.Extras.Cosignatures)
		return w.SaveCheckpoint(current.Signed, current.Extras)
	})
	return collected, errors.Join(quorumErr, err)
}

// Keep prior signatures for the same note, preferring freshly verified lines
// for a key that responded again.
func mergeWitnessLines(recent, existing [][]byte) [][]byte {
	merged := make([][]byte, 0, min(maxWitnesses, len(recent)+len(existing)))
	seen := make(map[keyIdentity]bool)
	for _, group := range [][][]byte{recent, existing} {
		for _, wire := range group {
			lines, err := parseSignatureLines(wire)
			if err != nil || len(lines) != 1 || seen[lines[0].keyIdentity] {
				continue
			}
			seen[lines[0].keyIdentity] = true
			merged = append(merged, wire)
			if len(merged) == maxWitnesses {
				return merged
			}
		}
	}
	return merged
}
