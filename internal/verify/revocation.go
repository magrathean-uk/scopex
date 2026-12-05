package verify

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	RevocationStatusVersion  = 1
	DefaultMaxRevocationAge  = 10 * time.Minute
	MaxRevocationStatusBytes = 256 << 10
)

var errRevocationStatus = errors.New("invalid revocation status")

// RevocationQuery asks about a grant and all of its signer keys at one tree head.
type RevocationQuery struct {
	V            int          `json:"v"`
	OrgID        string       `json:"org_id"`
	GrantDigest  canon.Digest `json:"grant_digest"`
	SignerKeyIDs []string     `json:"signer_key_ids"`
	From         int64        `json:"from"`
}

// RevocationStatus covers all requested subjects at one signed checkpoint.
// Revocations contains proved leaves. NotRevoked signs for the remaining subjects.
type RevocationStatus struct {
	V           int                   `json:"v"`
	Checkpoint  string                `json:"checkpoint"`
	Consistency tlog.ConsistencyProof `json:"consistency"`
	Revocations []bundle.EntryProof   `json:"revocations"`
	NotRevoked  string                `json:"not_revoked,omitempty"`
}

// RevocationStatusLookup fetches signed status. The verifier authenticates every answer.
type RevocationStatusLookup interface {
	LookupRevocations(ctx context.Context, query RevocationQuery) (RevocationStatus, error)
}

// RevocationStatusFunc adapts a lookup function, including one over an open transaction.
type RevocationStatusFunc func(context.Context, RevocationQuery) (RevocationStatus, error)

func (f RevocationStatusFunc) LookupRevocations(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
	return f(ctx, q)
}

func (q RevocationQuery) valid() bool {
	if q.V != RevocationStatusVersion || !grant.ValidID(q.OrgID) || q.GrantDigest == (canon.Digest{}) ||
		q.From <= 0 || q.From > tlog.MaxTreeSize || len(q.SignerKeyIDs) == 0 || len(q.SignerKeyIDs) > sig.MaxSignatures {
		return false
	}
	for i, id := range q.SignerKeyIDs {
		if !grant.ValidID(id) || (i > 0 && q.SignerKeyIDs[i-1] >= id) {
			return false
		}
	}
	return true
}

func (s RevocationStatus) valid() bool {
	return s.V == RevocationStatusVersion && s.Checkpoint != "" &&
		len(s.Checkpoint) <= tlog.MaxCheckpointBytes && len(s.NotRevoked) <= tlog.MaxCheckpointBytes &&
		s.Revocations != nil && len(s.Revocations) <= sig.MaxSignatures+1 && len(s.Consistency.Hashes) <= 53
}

// DecodeRevocationQuery strictly decodes the v1 status request.
func DecodeRevocationQuery(wire []byte) (RevocationQuery, error) {
	var q RevocationQuery
	if decodeRevocationWire(wire, &q) != nil || !q.valid() {
		return RevocationQuery{}, errRevocationStatus
	}
	return q, nil
}

// DecodeRevocationStatus strictly decodes a response without assigning it trust.
func DecodeRevocationStatus(wire []byte) (RevocationStatus, error) {
	var s RevocationStatus
	if decodeRevocationWire(wire, &s) != nil || !s.valid() {
		return RevocationStatus{}, errRevocationStatus
	}
	return s, nil
}

func decodeRevocationWire(wire []byte, dst any) error {
	if len(wire) > MaxRevocationStatusBytes || canon.Decode(wire, dst) != nil {
		return errRevocationStatus
	}
	received, err := canon.JSON(wire)
	if err != nil {
		return errRevocationStatus
	}
	want, err := canon.Marshal(dst)
	if err != nil || !bytes.Equal(received, want) {
		return errRevocationStatus
	}
	return nil
}

func absenceNote(checkpoint string, size int64, q RevocationQuery, missingGrant bool, missingKeys []string) (string, error) {
	// The type separates the signed assertion from any other log-key signature.
	statement := struct {
		Type             string       `json:"type"`
		V                int          `json:"v"`
		CheckpointDigest canon.Digest `json:"checkpoint_digest"`
		TreeSize         int64        `json:"tree_size"`
		OrgID            string       `json:"org_id"`
		GrantDigest      canon.Digest `json:"grant_digest,omitzero"`
		KeyIDs           []string     `json:"key_ids,omitempty"`
	}{Type: "scopex.revocation.not-revoked", V: RevocationStatusVersion,
		CheckpointDigest: canon.Sum([]byte(checkpoint)), TreeSize: size, OrgID: q.OrgID, KeyIDs: missingKeys}
	if missingGrant {
		statement.GrantDigest = q.GrantDigest
	}
	data, err := canon.Marshal(statement)
	return string(data) + "\n", err
}

type checkedRevocations struct {
	grant *bundle.EntryProof
	keys  map[string]bundle.EntryProof
}

func (r checkedRevocations) missingKeys(q RevocationQuery) []string {
	var missing []string
	for _, id := range q.SignerKeyIDs {
		if _, ok := r.keys[id]; !ok {
			missing = append(missing, id)
		}
	}
	return missing
}

// checkRevocations keeps authenticated positive proofs even when absence cannot
// be authenticated for every subject. Only a complete answer renews freshness.
func checkRevocations(s RevocationStatus, q RevocationQuery, old tlog.Head, issue bundle.EntryProof,
	keys map[string]bundle.KeyProof, at time.Time, policy Policy) (checkedRevocations, bool) {
	maxAge := policy.MaxRevocationAge
	if maxAge == 0 {
		maxAge = DefaultMaxRevocationAge
	}
	head, err := tlog.VerifyCheckpoint([]byte(s.Checkpoint), policy.LogOrigin, policy.LogVerifierKey)
	if !s.valid() || err != nil || head.Time.Before(old.Time) || head.Time.After(at.Add(maxFutureSkew)) ||
		at.Sub(head.Time) > maxAge || tlog.VerifyConsistency(old, head, s.Consistency) != nil {
		return checkedRevocations{}, false
	}
	checked := checkedRevocations{keys: make(map[string]bundle.EntryProof, len(keys))}
	complete := true
	for _, proved := range s.Revocations {
		e := proved.Entry
		if e.OrgID != q.OrgID || e.RevokedAt.After(head.Time) || checkProof(head, proved) != nil {
			complete = false
			continue
		}
		switch e.Type {
		case tlog.GrantRevoke:
			if checked.grant != nil || e.GrantDigest != q.GrantDigest || proved.Proof.Index <= issue.Proof.Index ||
				e.RevokedAt.Before(issue.Entry.IssuedAt) {
				complete = false
				continue
			}
			checked.grant = &proved
		case tlog.KeyRevoke:
			key, ok := keys[e.KeyID]
			_, duplicate := checked.keys[e.KeyID]
			if !ok || duplicate || !tlog.SameKey(key.Enrolment.Entry, e) || proved.Proof.Index <= key.Enrolment.Proof.Index {
				complete = false
				continue
			}
			if oldRevoke := key.Revocation; oldRevoke != nil &&
				(oldRevoke.Proof.Index != proved.Proof.Index || !oldRevoke.Entry.RevokedAt.Equal(e.RevokedAt)) {
				complete = false
				continue
			}
			checked.keys[e.KeyID] = proved
		default:
			complete = false
		}
	}
	missingKeys := checked.missingKeys(q)
	if !complete || slices.ContainsFunc(missingKeys, func(id string) bool { return keys[id].Revocation != nil }) {
		return checked, false
	}
	if checked.grant != nil && len(missingKeys) == 0 {
		return checked, s.NotRevoked == ""
	}
	want, err := absenceNote(s.Checkpoint, head.Size, q, checked.grant == nil, missingKeys)
	verifier, keyErr := note.NewVerifier(policy.LogVerifierKey)
	if err != nil || keyErr != nil {
		return checked, false
	}
	signed, err := note.Open([]byte(s.NotRevoked), note.VerifierList(verifier))
	return checked, err == nil && signed.Text == want
}
