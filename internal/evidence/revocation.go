package evidence

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// ErrRevocationQuery reports a query that does not describe a grant in this
// log. Any other error is a failure of the store or of signing.
var ErrRevocationQuery = errors.New("revocation query does not match the log")

// ErrUnknownGrant reports a grant that the log does not hold. It comes with
// store.ErrNotFound, which alone can also mean that another record is missing.
var ErrUnknownGrant = errors.New("the log does not hold the grant")

// Revocations serves status from a single, consistent log snapshot. Without a
// signer it can serve positive proofs under the latest saved checkpoint.
type Revocations struct {
	Store  store.Store
	Signer *logsign.Signer
	Now    func() time.Time
}

var _ verify.RevocationStatusLookup = Revocations{}

func (s Revocations) LookupRevocations(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
	var status verify.RevocationStatus
	if s.Store == nil {
		return status, errors.New("revocation status needs a log store")
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	err := s.Store.View(ctx, func(r store.Reader) error {
		var err error
		status, err = Status(r, q, s.Signer, now().UTC())
		return err
	})
	return status, err
}

// Status answers within a transaction the caller already holds. A signer allows
// it to sign a fresh head and the absence statement. The store checks each row it
// reads against the leaf the row points to. A row that lost its revocation cannot
// be seen from here: logsign.Audit finds those.
func Status(r store.Reader, q verify.RevocationQuery, signer *logsign.Signer, now time.Time) (verify.RevocationStatus, error) {
	if !q.Valid() {
		return verify.RevocationStatus{}, ErrRevocationQuery
	}
	issue, revocation, err := r.GrantStatus(q.OrgID, q.GrantDigest)
	if errors.Is(err, store.ErrNotFound) {
		return verify.RevocationStatus{}, fmt.Errorf("%w: %w", ErrUnknownGrant, err)
	}
	if err != nil {
		return verify.RevocationStatus{}, err
	}
	if !slices.Equal(issue.Entry.SignerKeyIDs, q.SignerKeyIDs) || issue.Index >= q.From {
		return verify.RevocationStatus{}, ErrRevocationQuery
	}
	var cp store.Checkpoint
	if signer == nil {
		cp, err = r.LatestCheckpoint()
	} else {
		cp, err = signer.Fresh(r, now)
	}
	if err != nil {
		return verify.RevocationStatus{}, err
	}
	if q.From > cp.Head.Size {
		return verify.RevocationStatus{}, ErrRevocationQuery
	}
	proof, err := tlog.ProveConsistency(r, q.From, cp.Head.Size)
	if err != nil {
		return verify.RevocationStatus{}, err
	}
	status := verify.RevocationStatus{V: verify.RevocationStatusVersion, Checkpoint: string(cp.Signed),
		Consistency: proof, Revocations: make([]bundle.EntryProof, 0, 1+len(q.SignerKeyIDs))}
	missingGrant := !covers(cp, revocation)
	var revokingKey store.Key
	if !missingGrant {
		proved, err := prove(r, cp.Head.Size, *revocation)
		if err != nil {
			return verify.RevocationStatus{}, err
		}
		status.Revocations = append(status.Revocations, proved)
		// Any key of the organisation may revoke, so the verifier's bundle need
		// not hold the one that did.
		revokingKey, err = r.Key(q.OrgID, revocation.Entry.RevocationSignature.KeyID)
		if err != nil {
			return verify.RevocationStatus{}, err
		}
		enrolment, err := prove(r, cp.Head.Size, revokingKey.Record)
		if err != nil {
			return verify.RevocationStatus{}, err
		}
		status.RevokingKey = &enrolment
	}
	var missingKeys []string
	for _, id := range q.SignerKeyIDs {
		key := revokingKey
		if key.Entry.KeyID != id {
			if key, err = r.Key(q.OrgID, id); err != nil {
				return verify.RevocationStatus{}, err
			}
		}
		if !covers(cp, key.Revocation) {
			missingKeys = append(missingKeys, id)
			continue
		}
		proved, err := prove(r, cp.Head.Size, *key.Revocation)
		if err != nil {
			return verify.RevocationStatus{}, err
		}
		status.Revocations = append(status.Revocations, proved)
	}
	if signer != nil && (missingGrant || len(missingKeys) != 0) {
		status.NotRevoked, err = signAbsence(signer, status.Checkpoint, cp.Head.Size, q, missingGrant, missingKeys)
		if err != nil {
			return verify.RevocationStatus{}, err
		}
	}
	return status, nil
}

func signAbsence(signer *logsign.Signer, checkpoint string, size int64, q verify.RevocationQuery,
	missingGrant bool, missingKeys []string) (string, error) {
	text, err := verify.AbsenceNote(checkpoint, size, q, missingGrant, missingKeys)
	if err != nil {
		return "", err
	}
	key, err := note.NewSigner(signer.SignerKey())
	if err != nil {
		return "", errors.New("invalid log signing key")
	}
	signed, err := note.Sign(&note.Note{Text: text}, key)
	if err != nil {
		return "", errors.New("could not sign the revocation status")
	}
	return string(signed), nil
}
