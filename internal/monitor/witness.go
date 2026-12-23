package monitor

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	// DefaultWitnessGrace is longer than the interval at which scopexd asks a
	// witness again that did not answer the first time.
	DefaultWitnessGrace = 15 * time.Minute
	witnessRetry        = 30 * time.Second
	maxUnwitnessed      = 8
)

// unwitnessed is an accepted checkpoint without a verified witness quorum.
type unwitnessed struct {
	head   tlog.Head
	signed string
	since  time.Time
}

type anchoringResponse struct {
	Size           *int64   `json:"size"`
	Checkpoint     string   `json:"checkpoint"`
	LogPublicKey   string   `json:"log_public_key"`
	Cosignatures   [][]byte `json:"cosignatures"`
	TimestampProof []byte   `json:"timestamp_proof"`
}

func (m *Monitor) quorum(signed string, cosignatures [][]byte) bool {
	_, err := m.config.Witnesses.VerifyWitnesses([]byte(signed), cosignatures)
	return err == nil
}

// watchWitnesses notes whether the newest accepted checkpoint has its quorum.
// Cosignatures arrive after publication, so a missing quorum is no alarm yet.
func (m *Monitor) watchWitnesses(signed string, head tlog.Head, cosignatures [][]byte) {
	if len(m.config.Witnesses.Keys) == 0 || (m.witnessed && head.Size <= m.witnessedSize) {
		return
	}
	if m.quorum(signed, cosignatures) {
		m.cosigned(head.Size)
		return
	}
	if n := len(m.pending); n != 0 && m.pending[n-1].head.Size == head.Size {
		return
	}
	m.pending = append(m.pending, unwitnessed{head, signed, m.now()})
	if len(m.pending) > maxUnwitnessed {
		// Keep the oldest, which decides when the grace period ends.
		m.pending = slices.Delete(m.pending, 1, 2)
	}
}

// cosigned settles every accepted checkpoint up to size, because each one is
// proved to be a prefix of the next.
func (m *Monitor) cosigned(size int64) {
	m.witnessed, m.witnessedSize = true, size
	m.pending = slices.DeleteFunc(m.pending, func(p unwitnessed) bool { return p.head.Size <= size })
	if m.raised[alarmName(ErrUnwitnessed)] && m.overdue() == nil {
		m.settle(ErrUnwitnessed)
		m.notify("witness quorum verified again at size %d", size)
	}
}

// checkWitnesses reads the evidence of the waiting checkpoints once more, the
// newest first. The next check goes on if the server makes it wait.
func (m *Monitor) checkWitnesses(ctx context.Context) error {
	begin := m.now()
	for i := len(m.pending) - 1; i >= 0 && m.now().Sub(begin) < maxRetryAfter; i-- {
		head := m.pending[i].head
		path := "v1/log/checkpoints/" + strconv.FormatInt(head.Size, 10) + "/anchoring"
		raw, err := m.get(ctx, path, maxHeadResponse, nil, false)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var response anchoringResponse
		if err != nil || canon.Decode(raw, &response) != nil || response.Size == nil ||
			(tlog.Extras{Cosignatures: response.Cosignatures}).Validate() != nil {
			continue // Evidence that cannot be read counts as missing.
		}
		// The log can have signed the same tree again with a later time.
		signed, err := tlog.VerifyCheckpoint([]byte(response.Checkpoint), m.config.Origin, m.config.LogPublicKey)
		if err != nil || signed.Size != head.Size || signed.Root != head.Root {
			continue
		}
		if m.quorum(response.Checkpoint, response.Cosignatures) {
			m.cosigned(head.Size)
			break
		}
	}
	return nil
}

// overdue reports a checkpoint that stayed without its quorum for too long.
func (m *Monitor) overdue() error {
	if len(m.pending) == 0 || m.now().Sub(m.pending[0].since) < m.config.WitnessGrace {
		return nil
	}
	oldest := m.pending[0]
	return fmt.Errorf("%w: the required witnesses have not cosigned %s within %s; the server may be showing this "+
		"monitor another history than the witnesses, so compare the checkpoint with theirs; it is %q",
		ErrUnwitnessed, describe(oldest.head), m.config.WitnessGrace, oldest.signed)
}

// watchQuorum raises the alarm for an overdue checkpoint while the leaves are
// read, because Follow sees it only after a complete check.
func (m *Monitor) watchQuorum(ctx context.Context) error {
	if m.overdue() == nil || m.raised[alarmName(ErrUnwitnessed)] {
		return nil
	}
	if err := m.checkWitnesses(ctx); err != nil {
		return err
	}
	if err := m.overdue(); err != nil && m.raise(err) {
		m.notify("%v", err)
	}
	return nil
}

// awaitWitnesses checks the log again until every accepted checkpoint is
// covered by a quorum or the grace period is over.
func (m *Monitor) awaitWitnesses(ctx context.Context) error {
	if len(m.pending) != 0 {
		m.notify("waiting up to %s for witness cosignatures", m.config.WitnessGrace)
	}
	for len(m.pending) != 0 {
		if err := m.overdue(); err != nil {
			return err
		}
		if err := m.wait(ctx, witnessRetry); err != nil {
			return err
		}
		if err := m.Poll(ctx); err != nil && !m.temporary(err) {
			return err
		}
	}
	return nil
}
