// Package verify authenticates Scopex grants against a caller's policy, time and target.
package verify

import (
	"context"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type Status string

const VerdictVersion = 3

const (
	Valid                   Status = "valid"
	ValidWithWarnings       Status = "valid-with-warnings"
	Invalid                 Status = "invalid"
	Expired                 Status = "expired"
	NotYetValid             Status = "not-yet-valid"
	Revoked                 Status = "revoked"
	TargetNotInScope        Status = "target-not-in-scope"
	TargetPartiallyExcluded Status = "target-partially-excluded"
	Unverifiable            Status = "unverifiable"
	// ActivityNotAuthorised: the requested activity is not in the grant or a
	// constraint flag forbids it.
	ActivityNotAuthorised Status = "activity-not-authorised"
	// TesterNotBound: policy requires a tester proof and none was valid.
	TesterNotBound Status = "tester-unbound"
)

type Reason string

const (
	SchemaInvalid               Reason = "schema_invalid"
	PolicyInvalid               Reason = "policy_invalid"
	SignatureInvalid            Reason = "signature_invalid"
	LogTrustMissing             Reason = "log_trust_missing"
	CheckpointInvalid           Reason = "checkpoint_invalid"
	LogProofInvalid             Reason = "log_proof_invalid"
	LogBindingInvalid           Reason = "log_binding_invalid"
	IdentityEvidenceInvalid     Reason = "identity_evidence_invalid"
	IdentityEvidenceUnverified  Reason = "identity_evidence_unverified"
	KeyNotYetEnrolled           Reason = "key_not_yet_enrolled"
	KeyRevokedAtIssuance        Reason = "key_revoked_at_issuance"
	KeyRevokedAfterIssuance     Reason = "key_revoked_after_issuance"
	SignerAssuranceInsufficient Reason = "signer_assurance_insufficient"
	SignerMemberAssurance       Reason = "signer_member_assurance"
	SignerCountInsufficient     Reason = "signer_count_insufficient"
	WindowNotStarted            Reason = "window_not_started"
	WindowEnded                 Reason = "window_ended"
	OutsideBusinessHours        Reason = "outside_business_hours"
	TargetInvalid               Reason = "target_invalid"
	TargetExcluded              Reason = "target_excluded"
	TargetPartialExclusion      Reason = "target_partially_excluded"
	TargetUnmatched             Reason = "target_unmatched"
	TargetBasisAsserted         Reason = "target_basis_asserted"
	MixedScriptHostname         Reason = "mixed_script_hostname"
	RevocationUnchecked         Reason = "revocation_unchecked"
	RevocationUnverified        Reason = "revocation_unverified"
	RevocationLookupFailed      Reason = "revocation_lookup_failed"
	GrantRevoked                Reason = "grant_revoked"
	CheckpointStale             Reason = "checkpoint_stale"
	CheckpointFromFuture        Reason = "checkpoint_from_future"
	TesterUnbound               Reason = "tester_unbound"
	TesterProofRequired         Reason = "tester_proof_required"
	TesterProofInvalid          Reason = "tester_proof_invalid"
	// DomainControlUnverified: a key logged at domain-control failed the live
	// DNS check and was treated as idp-member.
	DomainControlUnverified Reason = "domain_control_unverified"
	ActivityNotListed       Reason = "activity_not_listed"
	ActivityForbidden       Reason = "activity_forbidden_by_constraint"
	ActivityInvalid         Reason = "activity_invalid"
	// IdentityOperatorAttestedReason: identity_basis is operator-attested.
	IdentityOperatorAttestedReason Reason = "identity_operator_attested"
)

type TargetBasis struct {
	Index   int         `json:"index"`
	Basis   grant.Basis `json:"basis"`
	Matched bool        `json:"matched"`
}

type SignerAssurance struct {
	KeyID     string               `json:"key_id"`
	Level     tlog.SignerAssurance `json:"level"`
	RevokedAt time.Time            `json:"revoked_at,omitzero"`
}

type UntrustedText struct {
	TesterName string `json:"tester_name"`
	Contact    string `json:"contact"`
	Notes      string `json:"notes"`
}

type Verdict struct {
	V                        int                `json:"v"`
	Status                   Status             `json:"status"`
	Reasons                  []Reason           `json:"reason_codes"`
	Targets                  []TargetBasis      `json:"targets"`
	ExcludedSelectors        []grant.Exclusion  `json:"excluded_selectors,omitempty"`
	Organisation             tlog.IdentityLevel `json:"organisation_assurance,omitempty"`
	Signers                  []SignerAssurance  `json:"signer_assurance"`
	IdentityEvidenceVerified bool               `json:"identity_evidence_verified"`
	IdentityBasis            IdentityBasis      `json:"identity_basis,omitempty"`
	CheckpointAgeSeconds     *int64             `json:"checkpoint_age_seconds,omitempty"`
	TesterBound              bool               `json:"tester_bound"`
	Activities               []grant.Activity   `json:"activities,omitempty"`
	Constraints              *grant.Constraints `json:"constraints,omitempty"`
	Activity                 grant.Activity     `json:"activity,omitempty"`
	Untrusted                *UntrustedText     `json:"untrusted_text,omitempty"`
}

// RevocationLookup is the legacy unsigned grant-status source. It can cause a
// conservative denial and cannot renew checkpoint freshness or support Valid.
// New callers should use RevocationStatusLookup.
type RevocationLookup interface {
	GrantRevokedAt(ctx context.Context, orgID string, digest canon.Digest) (time.Time, error)
}

// KeyRevocationLookup is the legacy unsigned key-status source. New callers
// should use RevocationStatusLookup.
type KeyRevocationLookup interface {
	KeyRevokedAt(ctx context.Context, orgID, keyID string) (time.Time, error)
}

// IdentityVerifier checks caller-trusted provider or domain evidence.
type IdentityVerifier interface {
	VerifyIdentity(ctx context.Context, registration tlog.Entry, committedEvidence []byte) error
}

const DefaultMaxCheckpointAge = 24 * time.Hour

// Policy pins the trusted log and verification requirements independently of the bundle.
// Zero MinimumSigners and MaxCheckpointAge select defaults of one and 24 hours.
type Policy struct {
	LogOrigin            string
	LogVerifierKey       string
	WebAuthn             sig.WebAuthnPolicy
	MinimumSigners       int
	RequireStrongSigners bool
	MaxCheckpointAge     time.Duration
	MaxRevocationAge     time.Duration
	// RequireTester makes a missing or invalid tester proof non-valid
	// (status tester-unbound, or invalid for a proof that fails).
	RequireTester bool
	// Activity is the caller's requested activity for this verification.
	// Empty skips the activity check; otherwise it must be listed in the
	// grant and not forbidden by a constraint flag.
	Activity         grant.Activity
	RevocationStatus RevocationStatusLookup
	Revocations      RevocationLookup
	KeyRevocations   KeyRevocationLookup
	Identity         IdentityVerifier
	// KeyIdentity, when set, checks every signing key live (DNSIdentity).
	KeyIdentity KeyIdentityVerifier
	// RequireIndependentIdentity turns an operator-attested identity basis
	// into valid-with-warnings. When false it is reported as a reason only.
	RequireIndependentIdentity bool
}
