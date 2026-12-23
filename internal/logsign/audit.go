package logsign

import (
	"context"
	"errors"
	"fmt"
	"slices"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// auditBatch bounds one read transaction, so that an audit of a long log does not
// keep SQLite from cleaning up after writers.
const auditBatch = 256

// Audit compares the whole stored log with its newest signed checkpoint:
//
//   - every tree hash is computed again from the leaves and compared;
//   - every leaf must be the one that its row in the organisation, key or grant
//     table points to. A row that has lost its revocation is found here. Status
//     answers cannot see it, because the row is all they read.
//
// A row that no leaf stands behind needs no search: the store refuses it when it
// is read. Leaves are never changed once written, so the log may grow meanwhile.
// progress may be nil. A log without a checkpoint is store.ErrNotFound.
func Audit(ctx context.Context, s store.Store, signer *Signer, progress func(done, total int64)) error {
	var head tlog.Head
	err := s.View(ctx, func(r store.Reader) error {
		cp, err := signer.CheckHead(r)
		head = cp.Head
		return err
	})
	if err != nil {
		return err
	}
	for done := int64(0); done < head.Size; {
		end := min(done+auditBatch, head.Size)
		err := s.View(ctx, func(r store.Reader) error {
			for index := done; index < end; index++ {
				if err := auditLeaf(r, index); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		done = end
		if progress != nil {
			progress(done, head.Size)
		}
	}
	// The hashes now follow from the leaves. They must still give the signed root.
	return s.View(ctx, func(r store.Reader) error {
		root, err := tlog.Root(r, head.Size)
		if err != nil {
			return damaged(err)
		}
		if root != head.Root {
			return ErrHeadMismatch
		}
		return nil
	})
}

func auditLeaf(r store.Reader, index int64) error {
	fault := func(what string) error { return fmt.Errorf("%w: leaf %d %s", ErrHeadMismatch, index, what) }
	raw, err := r.Leaf(index)
	if errors.Is(err, store.ErrNotFound) {
		return fault("is missing")
	}
	if err != nil {
		return err
	}
	// The hashes to the left, which this reads, belong to leaves checked before.
	want, err := merkle.StoredHashes(index, raw, r)
	if err != nil {
		return damaged(err)
	}
	positions := make([]int64, len(want))
	for i := range positions {
		positions[i] = merkle.StoredHashCount(index) + int64(i)
	}
	stored, err := r.ReadHashes(positions)
	if err != nil {
		return damaged(err)
	}
	if !slices.Equal(stored, want) {
		return fault("does not match its tree hashes")
	}
	entry, err := tlog.DecodeEntry(raw)
	if err != nil {
		return fault("is not a valid entry")
	}
	indexed, err := indexedAt(r, entry)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInconsistent) || (err == nil && indexed != index) {
		return fault("is not the one its table row points to")
	}
	return err
}

// indexedAt returns the position that the tables give for an entry, or -1 if its
// row exists without it.
func indexedAt(r store.Reader, entry tlog.Entry) (int64, error) {
	position := func(record *store.Record) int64 {
		if record == nil {
			return -1
		}
		return record.Index
	}
	switch entry.Type {
	case tlog.OrgRegister:
		org, err := r.Organisation(entry.OrgID)
		if err == nil && len(org.Evidence) != 0 && canon.Sum(org.Evidence) != entry.EvidenceDigest {
			return -1, nil
		}
		return org.Index, err
	case tlog.KeyAdd:
		key, err := r.Key(entry.OrgID, entry.KeyID)
		return key.Index, err
	case tlog.KeyRevoke:
		key, err := r.Key(entry.OrgID, entry.KeyID)
		return position(key.Revocation), err
	case tlog.GrantIssue:
		issue, _, err := r.GrantStatus(entry.OrgID, entry.GrantDigest)
		return issue.Index, err
	default: // DecodeEntry admits no type beyond grant.revoke.
		_, revocation, err := r.GrantStatus(entry.OrgID, entry.GrantDigest)
		return position(revocation), err
	}
}
