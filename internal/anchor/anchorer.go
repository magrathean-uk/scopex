package anchor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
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
	Now          func() time.Time // Default: time.Now.
}

const (
	// A calendar normally completes a commitment within hours. After
	// resubmitAfter the anchorer asks the configured calendars once more, and
	// after abandonAfter it goes on with the latest checkpoint.
	resubmitAfter = 24 * time.Hour
	abandonAfter  = 7 * 24 * time.Hour

	maxProgress = 512

	// saveTimeout limits a write that goes on after the caller's time is up.
	saveTimeout = 5 * time.Second
)

// anchorProgress pins one checkpoint. Version 1 had no times.
type anchorProgress struct {
	Version   int          `json:"v"`
	Size      int64        `json:"size"`
	Digest    canon.Digest `json:"digest"`
	Started   time.Time    `json:"started,omitzero"`
	Submitted time.Time    `json:"submitted,omitzero"` // The latest submission to the calendars.
}

func (c AnchorConfig) now() time.Time {
	if c.Now == nil {
		return time.Now().UTC()
	}
	return c.Now()
}

func (c AnchorConfig) report(err error) {
	if c.Report != nil {
		c.Report(err)
	}
}

func (c AnchorConfig) save(progress anchorProgress) error {
	data, err := canon.Marshal(progress)
	if err != nil {
		return err
	}
	return statefile.Replace(c.ProgressPath, data)
}

// clear marks the checkpoint in progress as completed. The next one starts afresh.
func (c AnchorConfig) clear() error {
	if err := statefile.Replace(c.ProgressPath, []byte("null\n")); err != nil {
		return fmt.Errorf("the Bitcoin timestamp is verified and stored, but its progress record is not cleared yet: %w", err)
	}
	return nil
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
	var done completion
	for ctx.Err() == nil {
		delay := config.Interval
		var err error
		if done, err = anchorOnce(ctx, s, config, done); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			config.report(err)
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
// Nil means that a Bitcoin attestation was verified in this run. What failed beside
// that or beside a pending proof goes to config.Report.
func AnchorOnce(ctx context.Context, s store.Store, config AnchorConfig) error {
	_, err := anchorOnce(ctx, s, config, completion{})
	return err
}

// completion is the checkpoint that the anchorer completed last, if any.
type completion struct {
	digest canon.Digest
	// uncleared means that the progress file still names the checkpoint.
	uncleared bool
}

// anchorOnce returns the checkpoint it completed. It does nothing while the latest
// checkpoint is still done, the one completed before, except to clear its progress
// record if that failed.
func anchorOnce(ctx context.Context, s store.Store, config AnchorConfig, done completion) (completion, error) {
	none := completion{}
	if err := config.validate(); err != nil {
		return none, err
	}
	if s == nil {
		return none, errors.New("anchor requires a log store")
	}
	if done.uncleared {
		if err := config.clear(); err != nil {
			return done, err
		}
		done.uncleared = false
	}
	if done != none {
		latest, err := latestCheckpoint(ctx, s)
		if err != nil {
			return done, err
		}
		if canon.Sum(latest.Signed) == done.digest {
			return done, nil
		}
	}
	progress, cp, err := selectCheckpoint(ctx, s, config)
	if err != nil {
		return none, err
	}
	old := cp.Extras.TimestampProof
	if len(old) == 0 {
		var submission Submission
		submission, err = config.Timestamps.Submit(ctx, progress.Digest, config.Headers)
		if err != nil {
			return none, err
		}
		err = submitted(ctx, s, config, progress, cp, submission)
	} else {
		var proof []byte
		proof, _, err = config.Timestamps.Upgrade(ctx, old, progress.Digest, config.Headers)
		switch {
		case err == nil:
			if !bytes.Equal(proof, old) {
				err = saveTimestamp(ctx, s, cp, proof)
			}
		case ctx.Err() != nil:
		case errors.Is(err, errNoCalendar) && !errors.Is(err, ErrHeaderSource),
			config.now().Sub(progress.Submitted) >= resubmitAfter:
			stuck := err
			var submission Submission
			submission, err = config.Timestamps.Resubmit(ctx, old, progress.Digest, config.Headers)
			if err != nil {
				return none, errors.Join(stuck, fmt.Errorf("%w: could not submit again: %w", ErrCalendar, err))
			}
			if !errors.Is(stuck, ErrTimestampPending) || errors.Is(stuck, ErrCalendar) {
				config.report(stuck) // The new submission does not make up for this failure.
			}
			err = submitted(ctx, s, config, progress, cp, submission)
		}
	}
	if err != nil {
		return none, err
	}
	err = config.clear()
	return completion{progress.Digest, err != nil}, err
}

// submitted reports the calendars that failed and saves what the others gave. It
// returns ErrTimestampPending unless a calendar already had a Bitcoin proof, which
// the client has verified.
func submitted(ctx context.Context, s store.Store, config AnchorConfig, progress anchorProgress, cp store.Checkpoint, submission Submission) error {
	for _, failure := range submission.Failures {
		config.report(failure)
	}
	if err := saveTimestamp(ctx, s, cp, submission.Proof); err != nil {
		return err
	}
	progress.Submitted = config.now()
	if err := config.save(progress); err != nil {
		return err
	}
	if !submission.Confirmed {
		return ErrTimestampPending
	}
	return nil
}

func latestCheckpoint(ctx context.Context, s store.Store) (cp store.Checkpoint, err error) {
	err = s.View(ctx, func(r store.Reader) error {
		cp, err = r.LatestCheckpoint()
		return err
	})
	return cp, err
}

// readProgress returns nil if no checkpoint is in progress. The proofs are in
// the database, so a damaged record loses nothing: it is reported once and then
// replaced like a missing one.
func readProgress(config AnchorConfig) (*anchorProgress, error) {
	raw, err := statefile.Read(config.ProgressPath, maxProgress)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil && !errors.Is(err, statefile.ErrTooLarge) {
		return nil, err
	}
	var state *anchorProgress
	if err == nil {
		err = canon.Decode(raw, &state)
	}
	if err == nil && state != nil && (state.Version != 1 && state.Version != 2 || state.Size < 0 || state.Size > tlog.MaxTreeSize || state.Digest == (canon.Digest{})) {
		err = errors.New("it has unexpected values")
	}
	if err != nil {
		config.report(fmt.Errorf("the anchor progress file %s is damaged and will be replaced; continuing with the latest checkpoint: %w", config.ProgressPath, err))
		return nil, nil
	}
	return state, nil
}

func selectCheckpoint(ctx context.Context, s store.Store, config AnchorConfig) (anchorProgress, store.Checkpoint, error) {
	var cp store.Checkpoint
	state, err := readProgress(config)
	if err != nil {
		return anchorProgress{}, cp, err
	}
	now := config.now()
	var resume, abandoned, missing bool
	err = s.View(ctx, func(r store.Reader) error {
		if state != nil && !state.Started.IsZero() && now.Sub(state.Started) >= abandonAfter {
			abandoned = true
		} else if state != nil {
			saved, err := r.Checkpoint(state.Size)
			switch {
			case err == nil && canon.Sum(saved.Signed) == state.Digest:
				cp = saved
				resume = true
				return nil
			case err != nil && !errors.Is(err, store.ErrNotFound):
				return err
			}
			missing = err != nil
			// The core can publish a different signed note at the same size.
			// The store's size lookup can no longer address the superseded note.
		}
		var err error
		cp, err = r.LatestCheckpoint()
		return err
	})
	if err != nil {
		return anchorProgress{}, cp, err
	}
	next := anchorProgress{Version: 2, Size: cp.Head.Size, Digest: canon.Sum(cp.Signed), Started: now, Submitted: now}
	if resume && state.Version == 2 && !state.Started.After(now) && !state.Submitted.After(now) {
		return *state, cp, nil
	}
	if abandoned && next.Digest != state.Digest {
		config.report(fmt.Errorf("timestamping the checkpoint of size %d did not finish within %d days; the log keeps any proof stored for it; continuing with the latest checkpoint, size %d",
			state.Size, int(abandonAfter/(24*time.Hour)), next.Size))
	}
	if missing {
		config.report(fmt.Errorf("the log has no checkpoint of size %d, for which a Bitcoin timestamp is in progress; the database may be an older copy", state.Size))
	}
	return next, cp, config.save(next)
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
// updates its extras without overwriting timestamps written concurrently. It asks
// every witness again, also those that have cosigned the checkpoint before. The
// error is ErrWitnessQuorum if too few cosigned, and holds a SaveError if what they
// gave is not stored. Both can be true, and the result is the same in all cases.
func AttachCosignatures(ctx context.Context, s store.Store, cp store.Checkpoint, witnesses *WitnessClient) (Cosigning, error) {
	return attach(ctx, s, cp, witnesses, nil)
}

// AttachMissingCosignatures is AttachCosignatures for the witnesses that are not
// yet among the checkpoint's cosignatures. Those count towards the quorum. Call it
// again for the same checkpoint, read anew, while the result has failures or a
// SaveError.
func AttachMissingCosignatures(ctx context.Context, s store.Store, cp store.Checkpoint, witnesses *WitnessClient) (Cosigning, error) {
	return attach(ctx, s, cp, witnesses, cp.Extras.Cosignatures)
}

// SaveError means that the witnesses answered, but that the log store did not take
// their cosignatures.
type SaveError struct{ Err error }

func (e *SaveError) Error() string {
	return "could not save the witness cosignatures: " + e.Err.Error()
}
func (e *SaveError) Unwrap() error { return e.Err }

func attach(ctx context.Context, s store.Store, cp store.Checkpoint, witnesses *WitnessClient, held [][]byte) (Cosigning, error) {
	if s == nil || witnesses == nil {
		return Cosigning{}, errors.New("cosigning requires a log store and witness client")
	}
	collected, quorumErr := witnesses.collect(ctx, cp.Signed, held)
	if len(collected.Cosignatures) == 0 {
		return collected, quorumErr
	}
	// A slow witness may have used up the caller's time. What the others gave is
	// saved all the same.
	saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	err := s.Update(saving, func(w store.Writer) error {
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
	if err != nil {
		err = &SaveError{err}
	}
	return collected, errors.Join(quorumErr, err)
}

// Keep prior signatures for the same note, preferring freshly verified lines
// for a key that responded again.
func mergeWitnessLines(recent, existing [][]byte) [][]byte {
	merged := make([][]byte, 0, min(cosign.MaxWitnesses, len(recent)+len(existing)))
	seen := make(map[cosign.KeyIdentity]bool)
	for _, group := range [][][]byte{recent, existing} {
		for _, wire := range group {
			lines, err := cosign.ParseSignatureLines(wire)
			if err != nil || len(lines) != 1 || seen[lines[0].KeyIdentity] {
				continue
			}
			seen[lines[0].KeyIdentity] = true
			merged = append(merged, wire)
			if len(merged) == cosign.MaxWitnesses {
				return merged
			}
		}
	}
	return merged
}
