// Package bundle defines and decodes versioned, offline-verifiable grants.
package bundle

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const Version = 1

// MaxEvidenceBytes bounds the identity evidence that a bundle carries.
const MaxEvidenceBytes = 256 << 10

type EntryProof struct {
	Entry tlog.Entry          `json:"entry"`
	Proof tlog.InclusionProof `json:"proof"`
}

type KeyProof struct {
	Enrolment  EntryProof  `json:"enrolment"`
	Revocation *EntryProof `json:"revocation,omitempty"`
}

// Bundle contains the signed grant, the log evidence and optional opaque
// evidence. Trust settings such as the log verifier key are supplied separately.
type Bundle struct {
	V            int            `json:"v"`
	Grant        grant.Grant    `json:"grant"`
	Signatures   []sig.Envelope `json:"signatures"`
	Organisation EntryProof     `json:"org"`
	Keys         []KeyProof     `json:"keys"`
	Issue        EntryProof     `json:"grant_entry"`
	Checkpoint   string         `json:"checkpoint"`
	tlog.Extras
	IdentityEvidence []byte `json:"identity_evidence,omitempty"`
}

// Validate checks the bundle schema. Verification authenticates its signatures and proofs.
func (b Bundle) Validate() error {
	if err := b.Grant.Validate(); err != nil {
		return err
	}
	return b.validateEnvelope()
}

// GrantDigest does the work of Validate and also returns the digest of the
// grant. Validating a grant is costly, so a caller that needs both calls this.
func (b Bundle) GrantDigest() (canon.Digest, error) {
	digest, err := b.Grant.Digest()
	if err != nil {
		return canon.Digest{}, err
	}
	return digest, b.validateEnvelope()
}

// validateEnvelope checks everything around a grant that is already valid.
func (b Bundle) validateEnvelope() error {
	if b.V != Version || len(b.Checkpoint) == 0 || len(b.Checkpoint) > tlog.MaxCheckpointBytes ||
		!utf8.ValidString(b.Checkpoint) || len(b.IdentityEvidence) > MaxEvidenceBytes ||
		len(b.Keys) == 0 || len(b.Keys) > sig.MaxSignatures {
		return errors.New("invalid bundle version or size")
	}
	if !sig.ValidEd25519PublicKey(b.Grant.Tester.PublicKey) {
		return errors.New("invalid tester public key")
	}
	if err := sig.ValidateSet(b.Signatures); err != nil {
		return err
	}
	if err := b.Extras.Validate(); err != nil {
		return err
	}
	if err := b.Organisation.validate(tlog.OrgRegister); err != nil {
		return err
	}
	if err := b.Issue.validate(tlog.GrantIssue); err != nil {
		return err
	}
	for _, key := range b.Keys {
		if err := key.Enrolment.validate(tlog.KeyAdd); err != nil {
			return err
		}
		if key.Revocation != nil {
			if err := key.Revocation.validate(tlog.KeyRevoke); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p EntryProof) validate(expected tlog.EntryType) error {
	if p.Entry.Type != expected || p.Proof.Index < 0 || p.Proof.Index >= tlog.MaxTreeSize ||
		len(p.Proof.Hashes) > 52 {
		return errors.New("invalid bundle entry or inclusion proof bounds")
	}
	return p.Entry.Validate()
}

// Canonical encodes a bundle with an RFC 8785 grant member.
func (b Bundle) Canonical() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return canon.Marshal(b)
}

// Decode rejects duplicate and unknown fields, noncanonical grant bytes, and
// alternate encodings of wire values. Whitespace and member order in the
// enclosing bundle are permitted.
func Decode(data []byte) (Bundle, error) {
	b, _, err := DecodeWithDigest(data)
	return b, err
}

// DecodeWithDigest is Decode and also returns the digest of the grant bytes.
// It validates the grant once, because the input can come from anybody.
func DecodeWithDigest(data []byte) (Bundle, canon.Digest, error) {
	var wire struct {
		Bundle
		RawGrant jsontext.Value `json:"grant"`
	}
	fail := func(err error) (Bundle, canon.Digest, error) { return Bundle{}, canon.Digest{}, err }
	if err := canon.DecodeWithLimit(data, &wire, canon.MaxShortArray); err != nil {
		return fail(err)
	}
	g, err := grant.Decode(wire.RawGrant)
	if err != nil {
		return fail(err)
	}
	wire.Bundle.Grant = g
	if err := wire.Bundle.validateEnvelope(); err != nil {
		return fail(err)
	}
	canonical, err := canon.Marshal(wire.Bundle)
	if err != nil {
		return fail(err)
	}
	input, err := canon.JSON(data)
	if err != nil || !bytes.Equal(input, canonical) {
		return fail(errors.New("bundle wire values do not match schema"))
	}
	// grant.Decode accepts canonical bytes only, so these are the signed bytes.
	return wire.Bundle, canon.Sum(wire.RawGrant), nil
}
