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
	RevocationStatusVersion  = 2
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
// RevokingKey is the proved key.add leaf of the key that signed the grant.revoke
// leaf, so that a reader can check who revoked the grant.
type RevocationStatus struct {
	V           int                   `json:"v"`
	Checkpoint  string                `json:"checkpoint"`
	Consistency tlog.ConsistencyProof `json:"consistency"`
	Revocations []bundle.EntryProof   `json:"revocations"`
	NotRevoked  string                `json:"not_revoked,omitempty"`
	RevokingKey *bundle.EntryProof    `json:"revoking_key,omitempty"`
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

// Valid checks the shape of a query, not whether the log knows its subjects.
func (q RevocationQuery) Valid() bool {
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

// DecodeRevocationQuery strictly decodes a status request.
func DecodeRevocationQuery(wire []byte) (RevocationQuery, error) {
	var q RevocationQuery
	if decodeRevocationWire(wire, &q) != nil || !q.Valid() {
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
	if len(wire) > MaxRevocationStatusBytes || canon.DecodeWithLimit(wire, dst, canon.MaxShortArray) != nil {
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

// AbsenceNote returns the text that the log key signs for the queried subjects
// without a revocation at the checkpoint: the grant and the listed keys.
func AbsenceNote(checkpoint string, size int64, q RevocationQuery, missingGrant bool, missingKeys []string) (string, error) {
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
	grant  *bundle.EntryProof
	signed bool // a key of the organisation signed the grant's revocation
	keys   map[string]bundle.EntryProof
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

// signedByOrganisation reports whether an enrolled key of the organisation
// signed the logged revocation. The leaf alone shows only what the operator
// logged.
func signedByOrganisation(head tlog.Head, revoke bundle.EntryProof, key *bundle.EntryProof, policy sig.WebAuthnPolicy) bool {
	envelope := *revoke.Entry.RevocationSignature
	if key == nil || key.Entry.Type != tlog.KeyAdd || key.Entry.OrgID != revoke.Entry.OrgID ||
		key.Entry.KeyID != envelope.KeyID || key.Entry.Alg != envelope.Alg ||
		key.Proof.Index >= revoke.Proof.Index || checkProof(head, *key) != nil {
		return false
	}
	digest, err := tlog.RevocationDigest(revoke.Entry.OrgID, revoke.Entry.GrantDigest, revoke.Entry.RevokedAt)
	return err == nil && sig.VerifyRevocation(envelope, key.Entry.PublicKey, digest, policy) == nil
}

// checkRevocations keeps every revocation proved under an authentic checkpoint,
// whatever the checkpoint's age or the time in the leaf, because a revocation is
// permanent. Times, consistency with the bundle and the absence statement decide
// only whether the answer is complete. Only a complete answer renews freshness.
func checkRevocations(s RevocationStatus, q RevocationQuery, old tlog.Head, issue bundle.EntryProof,
	keys map[string]bundle.KeyProof, at time.Time, policy Policy) (checkedRevocations, bool) {
	maxAge := policy.MaxRevocationAge
	if maxAge == 0 {
		maxAge = DefaultMaxRevocationAge
	}
	head, err := tlog.VerifyCheckpoint([]byte(s.Checkpoint), policy.LogOrigin, policy.LogVerifierKey)
	if !s.valid() || err != nil {
		return checkedRevocations{}, false
	}
	checked := checkedRevocations{keys: make(map[string]bundle.EntryProof, len(keys))}
	complete := !head.Time.Before(old.Time) && !head.Time.After(at.Add(maxFutureSkew)) &&
		at.Sub(head.Time) <= maxAge && tlog.VerifyConsistency(old, head, s.Consistency) == nil
	for _, proved := range s.Revocations {
		e := proved.Entry
		if e.OrgID != q.OrgID || checkProof(head, proved) != nil {
			complete = false
			continue
		}
		// An honest log has no such time, but the leaf still revokes.
		if e.RevokedAt.After(head.Time) || (e.Type == tlog.GrantRevoke && e.RevokedAt.Before(issue.Entry.IssuedAt)) {
			complete = false
		}
		switch e.Type {
		case tlog.GrantRevoke:
			// The leaf may precede the bundle's issue leaf: logging a revoked
			// grant a second time does not bring it back.
			if checked.grant != nil || e.GrantDigest != q.GrantDigest {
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
	if checked.grant != nil {
		// A revocation without a good signature still counts: refusing it could
		// only turn a denial into a permission.
		checked.signed = signedByOrganisation(head, *checked.grant, s.RevokingKey, policy.WebAuthn)
	} else if s.RevokingKey != nil {
		complete = false
	}
	missingKeys := checked.missingKeys(q)
	if !complete || slices.ContainsFunc(missingKeys, func(id string) bool { return keys[id].Revocation != nil }) {
		return checked, false
	}
	if checked.grant != nil && len(missingKeys) == 0 {
		return checked, s.NotRevoked == ""
	}
	want, err := AbsenceNote(s.Checkpoint, head.Size, q, checked.grant == nil, missingKeys)
	verifier, keyErr := note.NewVerifier(policy.LogVerifierKey)
	if err != nil || keyErr != nil {
		return checked, false
	}
	signed, err := note.Open([]byte(s.NotRevoked), note.VerifierList(verifier))
	return checked, err == nil && signed.Text == want
}
