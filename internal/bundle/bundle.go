// Package bundle builds and decodes versioned, offline-verifiable grants.
package bundle

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const Version = 1

var ErrCheckpointBehind = errors.New("checkpoint does not cover the requested grant")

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
	if b.V != Version || len(b.Checkpoint) == 0 || len(b.Checkpoint) > tlog.MaxCheckpointBytes ||
		!utf8.ValidString(b.Checkpoint) || len(b.IdentityEvidence) > store.MaxEvidenceBytes ||
		len(b.Keys) == 0 || len(b.Keys) > sig.MaxSignatures {
		return errors.New("invalid bundle version or size")
	}
	if err := b.Grant.Validate(); err != nil {
		return err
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
	var wire struct {
		Bundle
		RawGrant jsontext.Value `json:"grant"`
	}
	if err := canon.Decode(data, &wire); err != nil {
		return Bundle{}, err
	}
	g, err := grant.Decode(wire.RawGrant)
	if err != nil {
		return Bundle{}, err
	}
	wire.Bundle.Grant = g
	canonical, err := wire.Bundle.Canonical()
	if err != nil {
		return Bundle{}, err
	}
	input, err := canon.JSON(data)
	if err != nil || !bytes.Equal(input, canonical) {
		return Bundle{}, errors.New("bundle wire values do not match schema")
	}
	return wire.Bundle, nil
}

// Build constructs a bundle at the latest saved checkpoint in a consistent snapshot.
func Build(ctx context.Context, s store.Store, grantID string) (Bundle, error) {
	var b Bundle
	err := s.View(ctx, func(r store.Reader) error {
		checkpoint, err := r.LatestCheckpoint()
		if err != nil {
			return err
		}
		b, err = FromSnapshot(r, grantID, checkpoint)
		return err
	})
	return b, err
}

// FromSnapshot builds against a specific saved checkpoint from the same store
// transaction. It can also be used directly after issuing and signing a checkpoint.
func FromSnapshot(r store.Reader, grantID string, checkpoint store.Checkpoint) (Bundle, error) {
	g, err := r.Grant(grantID)
	if err != nil {
		return Bundle{}, err
	}
	if g.Index >= checkpoint.Head.Size {
		return Bundle{}, ErrCheckpointBehind
	}
	org, err := r.Organisation(g.Grant.OrgID)
	if err != nil {
		return Bundle{}, err
	}
	prove := func(record store.Record) (EntryProof, error) {
		proof, err := tlog.ProveInclusion(r, checkpoint.Head.Size, record.Index)
		return EntryProof{Entry: record.Entry, Proof: proof}, err
	}
	orgProof, err := prove(org.Record)
	if err != nil {
		return Bundle{}, err
	}
	issue, err := prove(g.Record)
	if err != nil {
		return Bundle{}, err
	}
	b := Bundle{V: Version, Grant: g.Grant, Signatures: g.Signatures, Organisation: orgProof, Issue: issue,
		Checkpoint: string(checkpoint.Signed), Extras: checkpoint.Extras, IdentityEvidence: org.Evidence}
	for _, signature := range g.Signatures {
		key, err := r.Key(g.Grant.OrgID, signature.KeyID)
		if err != nil {
			return Bundle{}, err
		}
		enrolment, err := prove(key.Record)
		if err != nil {
			return Bundle{}, err
		}
		withProof := KeyProof{Enrolment: enrolment}
		if key.Revocation != nil && key.Revocation.Index < checkpoint.Head.Size {
			revocation, err := prove(*key.Revocation)
			if err != nil {
				return Bundle{}, err
			}
			withProof.Revocation = &revocation
		}
		b.Keys = append(b.Keys, withProof)
	}
	if err := b.Validate(); err != nil {
		return Bundle{}, err
	}
	return b, nil
}
