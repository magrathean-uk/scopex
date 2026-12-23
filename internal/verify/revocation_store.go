package verify

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// ErrRevocationQuery reports a query that does not describe a grant in this
// log. Any other error is a failure of the store or of signing.
var ErrRevocationQuery = errors.New("revocation query does not match the log")

// StoreRevocations serves status from a single, consistent log snapshot. With
// no signing key it can serve positive proofs under the latest saved checkpoint.
type StoreRevocations struct {
	Store        store.Store
	LogOrigin    string
	LogSignerKey string
	Now          func() time.Time
}

func (s StoreRevocations) LookupRevocations(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
	var status RevocationStatus
	if s.Store == nil {
		return status, errRevocationStatus
	}
	if !q.valid() {
		return status, ErrRevocationQuery
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	err := s.Store.View(ctx, func(view store.Reader) error {
		var err error
		status, err = RevocationsFromSnapshot(view, q, s.LogOrigin, s.LogSignerKey, now().UTC())
		return err
	})
	return status, err
}

// RevocationsFromSnapshot builds status within a transaction the caller already
// holds. A signing key allows it to sign a fresh head and the absence statement.
func RevocationsFromSnapshot(view store.Reader, q RevocationQuery, origin, signerKey string, now time.Time) (RevocationStatus, error) {
	if !q.valid() {
		return RevocationStatus{}, ErrRevocationQuery
	}
	issued, err := view.GrantByDigest(q.OrgID, q.GrantDigest)
	if err != nil {
		return RevocationStatus{}, err
	}
	if !slices.Equal(issued.Entry.SignerKeyIDs, q.SignerKeyIDs) || issued.Index >= q.From {
		return RevocationStatus{}, ErrRevocationQuery
	}
	var cp store.Checkpoint
	if signerKey == "" {
		cp, err = view.LatestCheckpoint()
	} else {
		cp.Head, cp.Signed, err = tlog.NewCheckpoint(view, origin, signerKey, now)
	}
	if err != nil {
		return RevocationStatus{}, err
	}
	if q.From > cp.Head.Size {
		return RevocationStatus{}, ErrRevocationQuery
	}
	proof, err := tlog.ProveConsistency(view, q.From, cp.Head.Size)
	if err != nil {
		return RevocationStatus{}, err
	}
	status := RevocationStatus{V: RevocationStatusVersion, Checkpoint: string(cp.Signed),
		Consistency: proof, Revocations: make([]bundle.EntryProof, 0, 1+len(q.SignerKeyIDs))}
	include := func(revocation *store.Record) error {
		proved, err := tlog.ProveInclusion(view, cp.Head.Size, revocation.Index)
		if err == nil {
			status.Revocations = append(status.Revocations, bundle.EntryProof{Entry: revocation.Entry, Proof: proved})
		}
		return err
	}
	missingGrant := issued.Revocation == nil || issued.Revocation.Index >= cp.Head.Size
	if !missingGrant {
		if err := include(issued.Revocation); err != nil {
			return RevocationStatus{}, err
		}
	}
	var missingKeys []string
	for _, id := range q.SignerKeyIDs {
		key, err := view.Key(q.OrgID, id)
		if err != nil {
			return RevocationStatus{}, err
		}
		if key.Revocation == nil || key.Revocation.Index >= cp.Head.Size {
			missingKeys = append(missingKeys, id)
		} else if err := include(key.Revocation); err != nil {
			return RevocationStatus{}, err
		}
	}
	if signerKey != "" && (missingGrant || len(missingKeys) != 0) {
		text, err := absenceNote(status.Checkpoint, cp.Head.Size, q, missingGrant, missingKeys)
		if err != nil {
			return RevocationStatus{}, err
		}
		signer, err := note.NewSigner(signerKey)
		if err != nil {
			return RevocationStatus{}, err
		}
		signed, err := note.Sign(&note.Note{Text: text}, signer)
		if err != nil {
			return RevocationStatus{}, err
		}
		status.NotRevoked = string(signed)
	}
	return status, nil
}
