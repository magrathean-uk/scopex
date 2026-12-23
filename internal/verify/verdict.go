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

const VerdictVersion = 4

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

// The codes stand in the order of the checks that give them. Reasons and the
// table in docs/WIRE.md keep the same order.
const (
	SchemaInvalid     Reason = "schema_invalid"
	PolicyInvalid     Reason = "policy_invalid"
	SignatureInvalid  Reason = "signature_invalid"
	LogTrustMissing   Reason = "log_trust_missing"
	CheckpointInvalid Reason = "checkpoint_invalid"
	// LogOriginMismatch: the signed grant names another log than the pinned one.
	LogOriginMismatch Reason = "log_origin_mismatch"
	// WitnessUnchecked: the policy names no witnesses, so a fork of the log would
	// not be noticed.
	WitnessUnchecked Reason = "witness_unchecked"
	// WitnessQuorumUnmet: the bundle checkpoint lacks the required
	// cosignatures, or they are older than the policy allows.
	WitnessQuorumUnmet         Reason = "witness_quorum_unmet"
	LogProofInvalid            Reason = "log_proof_invalid"
	LogBindingInvalid          Reason = "log_binding_invalid"
	IdentityEvidenceInvalid    Reason = "identity_evidence_invalid"
	IdentityEvidenceUnverified Reason = "identity_evidence_unverified"
	KeyNotYetEnrolled          Reason = "key_not_yet_enrolled"
	// IdentityLookupFailed: a DNS lookup failed, so a signing key that was not
	// found is not proved to be missing.
	IdentityLookupFailed Reason = "identity_lookup_failed"
	// DomainControlUnverified: DNS did not confirm a logged domain-control level.
	// A signer key is then treated as idp-member.
	DomainControlUnverified Reason = "domain_control_unverified"
	// KeyNotInDNS: the organisation publishes keys in DNS and a signing key is not
	// among them, whatever level the log claims.
	KeyNotInDNS             Reason = "key_not_in_dns"
	KeyRevokedAtIssuance    Reason = "key_revoked_at_issuance"
	KeyRevokedAfterIssuance Reason = "key_revoked_after_issuance"
	// IdentityOperatorAttestedReason: identity_basis is operator-attested.
	IdentityOperatorAttestedReason Reason = "identity_operator_attested"
	SignerCountInsufficient        Reason = "signer_count_insufficient"
	SignerAssuranceInsufficient    Reason = "signer_assurance_insufficient"
	// SignerMemberAssurance: fewer keys above idp-member signed than the policy
	// needs signers. More member signatures do no harm.
	SignerMemberAssurance Reason = "signer_member_assurance"
	// RevocationUnchecked: nobody was asked whether the grant is revoked.
	RevocationUnchecked    Reason = "revocation_unchecked"
	RevocationUnverified   Reason = "revocation_unverified"
	RevocationLookupFailed Reason = "revocation_lookup_failed"
	// RevocationSignatureUnverified: the log holds a revocation, but no
	// signature of a key of the organisation could be verified on it.
	RevocationSignatureUnverified Reason = "revocation_signature_unverified"
	GrantRevoked                  Reason = "grant_revoked"
	WindowNotStarted              Reason = "window_not_started"
	WindowEnded                   Reason = "window_ended"
	// TimezoneUnknown: this build does not know the time zone of the daily hours.
	TimezoneUnknown        Reason = "timezone_unknown"
	OutsideBusinessHours   Reason = "outside_business_hours"
	TargetInvalid          Reason = "target_invalid"
	MixedScriptHostname    Reason = "mixed_script_hostname"
	TargetExcluded         Reason = "target_excluded"
	TargetUnmatched        Reason = "target_unmatched"
	TargetBasisAsserted    Reason = "target_basis_asserted"
	TargetPartialExclusion Reason = "target_partially_excluded"
	// ExclusionBelowTarget: the queried URL is in scope, but paths below it are
	// excluded.
	ExclusionBelowTarget Reason = "exclusion_below_target"
	// ActivityUnchecked: the policy names no activity, so the verdict covers the
	// target only.
	ActivityUnchecked    Reason = "activity_unchecked"
	ActivityInvalid      Reason = "activity_invalid"
	ActivityNotListed    Reason = "activity_not_listed"
	ActivityForbidden    Reason = "activity_forbidden_by_constraint"
	CheckpointFromFuture Reason = "checkpoint_from_future"
	CheckpointStale      Reason = "checkpoint_stale"
	TesterProofInvalid   Reason = "tester_proof_invalid"
	TesterProofRequired  Reason = "tester_proof_required"
	TesterUnbound        Reason = "tester_unbound"
)

// Reasons returns every reason code of this package in the documented order.
func Reasons() []Reason {
	return []Reason{
		SchemaInvalid, PolicyInvalid, SignatureInvalid, LogTrustMissing, CheckpointInvalid,
		LogOriginMismatch, WitnessUnchecked, WitnessQuorumUnmet, LogProofInvalid, LogBindingInvalid,
		IdentityEvidenceInvalid, IdentityEvidenceUnverified, KeyNotYetEnrolled, IdentityLookupFailed,
		DomainControlUnverified, KeyNotInDNS, KeyRevokedAtIssuance, KeyRevokedAfterIssuance,
		IdentityOperatorAttestedReason, SignerCountInsufficient, SignerAssuranceInsufficient,
		SignerMemberAssurance, RevocationUnchecked, RevocationUnverified, RevocationLookupFailed,
		RevocationSignatureUnverified, GrantRevoked, WindowNotStarted, WindowEnded, TimezoneUnknown,
		OutsideBusinessHours, TargetInvalid, MixedScriptHostname, TargetExcluded, TargetUnmatched,
		TargetBasisAsserted, TargetPartialExclusion, ExclusionBelowTarget, ActivityUnchecked,
		ActivityInvalid, ActivityNotListed, ActivityForbidden, CheckpointFromFuture, CheckpointStale,
		TesterProofInvalid, TesterProofRequired, TesterUnbound,
	}
}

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

// WitnessVerifier checks cosignatures of independent witnesses over a signed
// checkpoint. It returns the time by which the required quorum had cosigned,
// taken from the times that the witnesses signed.
type WitnessVerifier interface {
	VerifyWitnesses(checkpoint []byte, cosignatures [][]byte) (cosignedBy time.Time, err error)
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
	// Empty skips the activity check and is reported as activity_unchecked;
	// otherwise it must be listed in the grant and not forbidden by a
	// constraint flag.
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
	// Witnesses, when set, must accept the cosignatures of the bundle's
	// checkpoint. Nil is reported as witness_unchecked.
	Witnesses WitnessVerifier
	// MaxWitnessAge limits the age of the witnesses' own signed times. Zero
	// sets no limit.
	MaxWitnessAge time.Duration
}
