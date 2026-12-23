package logsign

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// auditBatch bounds the leaves or checkpoints of one read transaction, so that an
// audit of a long log does not keep SQLite from cleaning up after writers.
const auditBatch = 256

// Audit compares the whole stored log with its newest signed checkpoint:
//
//   - every tree hash is computed again from the leaves and compared;
//   - every leaf must be the one that its row in the organisation, key or grant
//     table points to. A row that has lost its revocation is found here. Status
//     answers cannot see it, because the row is all they read;
//   - every grant must be readable by its digest and its ID, and signed by the
//     keys that its leaf names. A passkey signature is only checked for its form,
//     because the relying party that it was made for is not in the log;
//   - every domain must belong to the organisation that registered it first;
//   - no row or tree hash may stand there without a leaf;
//   - every saved checkpoint must be signed by the log key and match the stored
//     tree at its size, and none may be filed under another size.
//
// Two things that may be missing are no fault, because the log can be right
// without them: identity evidence, of which the log may hold the digest alone,
// and an older checkpoint, because not every entry has one of its own. Leaves are
// never changed once written, so the log may grow meanwhile.
// progress may be nil. A log without a checkpoint is store.ErrNotFound.
func Audit(ctx context.Context, s store.Store, signer *Signer, progress func(done, total int64)) error {
	var head tlog.Head
	headErr := s.View(ctx, func(r store.Reader) error {
		cp, err := signer.CheckHead(r)
		head = cp.Head
		return err
	})
	if headErr != nil && !errors.Is(headErr, ErrHeadMismatch) {
		return headErr
	}
	// A damaged checkpoint can pass for the newest one, so it is named first.
	if err := auditCheckpoints(ctx, s, signer); err != nil {
		return err
	}
	if headErr != nil {
		return headErr
	}
	found := make(map[tlog.EntryType]int64)
	for done := int64(0); done < head.Size; {
		end := min(done+auditBatch, head.Size)
		err := s.View(ctx, func(r store.Reader) error {
			for index := done; index < end; index++ {
				kind, err := auditLeaf(r, index)
				if err != nil {
					return err
				}
				found[kind]++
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
	if err := s.View(ctx, func(r store.Reader) error { return auditRows(r, head.Size, found) }); err != nil {
		return err
	}
	return s.View(ctx, func(r store.Reader) error {
		if err := auditDomains(r); err != nil {
			return err
		}
		// The hashes now follow from the leaves. They must still give the signed root.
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

// auditCheckpoints reads the saved checkpoints in the order in which they were
// saved. Neither the size nor the time of a log ever goes back.
func auditCheckpoints(ctx context.Context, s store.Store, signer *Signer) error {
	var last tlog.Head
	serial := int64(math.MinInt64)
	for {
		err := s.View(ctx, func(r store.Reader) error {
			for range auditBatch {
				cp, next, err := r.NextCheckpoint(serial)
				if err != nil {
					return err
				}
				fault := func(what string) error {
					return fmt.Errorf("%w: the saved checkpoint of size %d %s", ErrHeadMismatch, cp.Head.Size, what)
				}
				head, err := tlog.VerifyCheckpoint(cp.Signed, signer.origin, signer.public)
				if err != nil {
					return fault("is not signed by the log key")
				}
				if head.Size < last.Size || head.Time.Before(last.Time) {
					return fault("is out of order")
				}
				size, err := r.LeafCount()
				if err != nil {
					return err
				}
				if head.Size > size {
					return fault("covers more entries than the log has")
				}
				root, err := tlog.Root(r, head.Size)
				if err != nil {
					return damaged(err)
				}
				if root != head.Root {
					return fault("does not match the stored tree")
				}
				last, serial = head, next
			}
			return nil
		})
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// auditRows looks for rows that no leaf stands behind. found holds the number of
// leaves of each type before size. Each of them has its own row, so a row more
// than that belongs to none.
func auditRows(r store.Reader, size int64, found map[tlog.EntryType]int64) error {
	counts, err := r.RowCounts(size)
	if err != nil {
		return err
	}
	for _, kind := range slices.Sorted(maps.Keys(counts.Records)) {
		if rows := counts.Records[kind]; rows != found[kind] {
			return fmt.Errorf("%w: a table has %d rows for %d entries of type %s", ErrHeadMismatch, rows, found[kind], kind)
		}
	}
	leaves, err := r.LeafCount()
	if err != nil {
		return err
	}
	if counts.Hashes != merkle.StoredHashCount(leaves) {
		return fmt.Errorf("%w: there are tree hashes that belong to no entry", ErrHeadMismatch)
	}
	return nil
}

// auditLeaf checks one leaf and returns its type.
func auditLeaf(r store.Reader, index int64) (tlog.EntryType, error) {
	fault := func(what string) (tlog.EntryType, error) {
		return "", fmt.Errorf("%w: leaf %d %s", ErrHeadMismatch, index, what)
	}
	raw, err := r.Leaf(index)
	if errors.Is(err, store.ErrNotFound) {
		return fault("is missing")
	}
	if err != nil {
		return "", err
	}
	// The hashes to the left, which this reads, belong to leaves checked before.
	want, err := merkle.StoredHashes(index, raw, r)
	if err != nil {
		return "", damaged(err)
	}
	positions := make([]int64, len(want))
	for i := range positions {
		positions[i] = merkle.StoredHashCount(index) + int64(i)
	}
	stored, err := r.ReadHashes(positions)
	if err != nil {
		return "", damaged(err)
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
		return fault("does not match its table row")
	}
	if err != nil {
		return "", fmt.Errorf("could not check leaf %d: %w", index, err)
	}
	return entry.Type, nil
}

// auditDomains compares the table that gives each domain to one organisation with
// the registrations. Schema version 1 let two organisations register one domain,
// and the first of them keeps it.
func auditDomains(r store.Reader) error {
	holders, err := r.DomainHolders()
	if errors.Is(err, store.ErrNotFound) {
		return nil // An older database, which has no such table yet.
	}
	if err != nil {
		return err
	}
	registrations, err := r.Registrations()
	if err != nil {
		return err
	}
	want := make(map[string]string, len(holders))
	for _, org := range registrations {
		for _, domain := range org.Entry.Domains {
			if _, held := want[domain]; !held {
				want[domain] = org.Entry.OrgID
			}
		}
	}
	if !maps.Equal(holders, want) {
		return fmt.Errorf("%w: the table of domains does not match the registrations", ErrHeadMismatch)
	}
	return nil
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
		return grantAt(r, entry)
	default: // DecodeEntry admits no type beyond grant.revoke.
		_, revocation, err := r.GrantStatus(entry.OrgID, entry.GrantDigest)
		return position(revocation), err
	}
}

// grantAt is indexedAt for an issued grant. It also checks what only the grant's
// own row holds: the ID, the text and the signatures.
func grantAt(r store.Reader, entry tlog.Entry) (int64, error) {
	g, err := r.GrantByDigest(entry.OrgID, entry.GrantDigest)
	if err != nil {
		return -1, err
	}
	named, err := r.Grant(g.Grant.GrantID)
	if err != nil || named.Index != g.Index {
		return -1, err
	}
	var signers []string
	for _, envelope := range g.Signatures {
		key, err := r.Key(entry.OrgID, envelope.KeyID)
		if err != nil {
			return -1, err
		}
		if key.Entry.Alg != envelope.Alg || (envelope.Alg == sig.Ed25519 &&
			sig.Verify(envelope, key.Entry.PublicKey, sig.GrantPurpose(g.Grant.V), entry.GrantDigest, sig.WebAuthnPolicy{}) != nil) {
			return -1, nil
		}
		signers = append(signers, envelope.KeyID)
	}
	slices.Sort(signers)
	if !slices.Equal(signers, entry.SignerKeyIDs) {
		return -1, nil
	}
	return g.Index, nil
}
