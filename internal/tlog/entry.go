// Package tlog implements Scopex's public, append-only transparency log.
package tlog

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
)

type EntryType string

const (
	OrgRegister EntryType = "org.register"
	KeyAdd      EntryType = "key.add"
	KeyRevoke   EntryType = "key.revoke"
	GrantIssue  EntryType = "grant.issue"
	GrantRevoke EntryType = "grant.revoke"
)

type IdentityMethod string
type IdentityLevel string
type SignerAssurance string

const (
	OIDCTenant IdentityMethod = "oidc-tenant"
	DNS        IdentityMethod = "dns"
	ESeal      IdentityMethod = "eseal"

	Tenant        IdentityLevel = "tenant"
	DomainControl IdentityLevel = "domain-control"
	Qualified     IdentityLevel = "qualified"

	IDPAdmin            SignerAssurance = "idp-admin"
	IDPMember           SignerAssurance = "idp-member"
	SignerDomainControl SignerAssurance = "domain-control"
)

// Entry is the v1 public leaf union. Each entry type admits only its own fields.
// There is no grant payload, tester, target, or test window in this union.
type Entry struct {
	Type  EntryType `json:"type"`
	OrgID string    `json:"org_id"`

	Domains        []string       `json:"domains,omitempty"`
	Method         IdentityMethod `json:"method,omitempty"`
	Level          IdentityLevel  `json:"level,omitempty"`
	EvidenceDigest canon.Digest   `json:"evidence_digest,omitzero"`

	KeyID     string          `json:"key_id,omitempty"`
	PublicKey []byte          `json:"public_key,omitempty"`
	Alg       sig.Algorithm   `json:"alg,omitempty"`
	Assurance SignerAssurance `json:"assurance,omitempty"`
	RoleTitle string          `json:"role_title,omitempty"`
	AddedAt   time.Time       `json:"added_at,omitzero"`

	GrantDigest  canon.Digest `json:"grant_digest,omitzero"`
	SignerKeyIDs []string     `json:"signer_key_ids,omitempty"`
	IssuedAt     time.Time    `json:"issued_at,omitzero"`

	RevokedAt           time.Time     `json:"revoked_at,omitzero"`
	RevocationSignature *sig.Envelope `json:"revocation_signature,omitempty"`
}

// Validate checks public entry fields, excluding external lookup and signature
// verification for a grant revocation.
func (e Entry) Validate() error {
	bad := errors.New("invalid transparency log entry")
	allowed := Entry{Type: e.Type, OrgID: e.OrgID}
	if !grant.ValidID(e.OrgID) {
		return bad
	}
	switch e.Type {
	case OrgRegister:
		allowed.Domains, allowed.Method, allowed.Level = e.Domains, e.Method, e.Level
		allowed.EvidenceDigest = e.EvidenceDigest
		domains, err := grant.NormalizeDomains(e.Domains)
		if err != nil || !slices.Equal(domains, e.Domains) ||
			e.EvidenceDigest == (canon.Digest{}) ||
			!((e.Method == OIDCTenant && e.Level == Tenant) ||
				(e.Method == DNS && e.Level == DomainControl) ||
				(e.Method == ESeal && e.Level == Qualified)) {
			return bad
		}
	case KeyAdd, KeyRevoke:
		allowed.KeyID, allowed.PublicKey, allowed.Alg = e.KeyID, e.PublicKey, e.Alg
		allowed.Assurance, allowed.RoleTitle, allowed.AddedAt = e.Assurance, e.RoleTitle, e.AddedAt
		if !grant.ValidID(e.KeyID) || sig.ValidatePublicKey(e.Alg, e.PublicKey) != nil ||
			!grant.ValidText(e.RoleTitle, 120, false) || !grant.ValidInstant(e.AddedAt) ||
			(e.Assurance != IDPAdmin && e.Assurance != IDPMember && e.Assurance != SignerDomainControl) {
			return bad
		}
		if e.Type == KeyRevoke {
			allowed.RevokedAt = e.RevokedAt
			if !grant.ValidInstant(e.RevokedAt) || e.RevokedAt.Before(e.AddedAt) {
				return bad
			}
		}
	case GrantIssue:
		allowed.GrantDigest, allowed.SignerKeyIDs, allowed.IssuedAt = e.GrantDigest, e.SignerKeyIDs, e.IssuedAt
		if e.GrantDigest == (canon.Digest{}) || !grant.ValidInstant(e.IssuedAt) ||
			len(e.SignerKeyIDs) == 0 || len(e.SignerKeyIDs) > sig.MaxSignatures {
			return bad
		}
		for i, id := range e.SignerKeyIDs {
			if !grant.ValidID(id) || (i > 0 && id <= e.SignerKeyIDs[i-1]) {
				return bad
			}
		}
	case GrantRevoke:
		allowed.GrantDigest, allowed.RevokedAt = e.GrantDigest, e.RevokedAt
		allowed.RevocationSignature = e.RevocationSignature
		if e.GrantDigest == (canon.Digest{}) || !grant.ValidInstant(e.RevokedAt) ||
			e.RevocationSignature == nil || e.RevocationSignature.Validate() != nil {
			return bad
		}
	default:
		return bad
	}
	if !reflect.DeepEqual(allowed, e) {
		return bad
	}
	return nil
}

// Canonical returns the exact public bytes hashed as a Merkle leaf.
func (e Entry) Canonical() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return canon.Marshal(e)
}

// DecodeEntry reads a canonical public leaf.
func DecodeEntry(data []byte) (Entry, error) {
	var e Entry
	if err := canon.Decode(data, &e); err != nil {
		return Entry{}, err
	}
	canonical, err := e.Canonical()
	if err != nil || !bytes.Equal(canonical, data) {
		return Entry{}, errors.New("invalid canonical log entry")
	}
	return e, nil
}

// RevocationDigest binds a detached signature to a grant revocation intent.
func RevocationDigest(orgID string, digest canon.Digest, at time.Time) (canon.Digest, error) {
	if !grant.ValidID(orgID) || digest == (canon.Digest{}) || !grant.ValidInstant(at) {
		return canon.Digest{}, errors.New("invalid grant revocation intent")
	}
	data, err := canon.Marshal(struct {
		Type        EntryType    `json:"type"`
		OrgID       string       `json:"org_id"`
		GrantDigest canon.Digest `json:"grant_digest"`
		RevokedAt   time.Time    `json:"revoked_at"`
	}{GrantRevoke, orgID, digest, at})
	if err != nil {
		return canon.Digest{}, err
	}
	return canon.Sum(data), nil
}

// SameKey compares the enrolment fields which must survive key revocation unchanged.
func SameKey(add, revoke Entry) bool {
	return add.Type == KeyAdd && revoke.Type == KeyRevoke &&
		add.OrgID == revoke.OrgID && add.KeyID == revoke.KeyID &&
		add.Alg == revoke.Alg && bytes.Equal(add.PublicKey, revoke.PublicKey) &&
		add.Assurance == revoke.Assurance && add.RoleTitle == revoke.RoleTitle &&
		add.AddedAt.Equal(revoke.AddedAt)
}
