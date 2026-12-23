package verify

import (
	"context"
	"slices"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const maxFutureSkew = 5 * time.Minute

func (v *Verdict) with(status Status, reason Reason) Verdict {
	v.Status = status
	v.add(reason)
	return *v
}

func (v *Verdict) add(reason Reason) {
	if !slices.Contains(v.Reasons, reason) {
		v.Reasons = append(v.Reasons, reason)
	}
}

func (v *Verdict) warn(reason Reason) {
	v.Status = ValidWithWarnings
	v.add(reason)
}

// VerifyBytes decodes untrusted wire bytes and authenticates the resulting bundle.
func VerifyBytes(ctx context.Context, wire []byte, target string, at time.Time, policy Policy, proof *TesterProof) Verdict {
	b, err := bundle.Decode(wire)
	if err != nil {
		return Verdict{V: VerdictVersion, Status: Invalid, Reasons: []Reason{SchemaInvalid}}
	}
	return Verify(ctx, b, target, at, policy, proof)
}

// Verify checks a typed bundle for one concrete target. For untrusted wire
// input, use VerifyBytes or decode with bundle.Decode first.
func Verify(ctx context.Context, b bundle.Bundle, target string, at time.Time, policy Policy, proof *TesterProof) Verdict {
	v := Verdict{V: VerdictVersion}
	if err := b.Validate(); err != nil {
		return v.with(Invalid, SchemaInvalid)
	}
	if !grant.ValidInstant(at.UTC()) || policy.MinimumSigners < 0 ||
		policy.MinimumSigners > sig.MaxSignatures || policy.MaxCheckpointAge < 0 || policy.MaxRevocationAge < 0 {
		return v.with(Unverifiable, PolicyInvalid)
	}
	minimum := max(policy.MinimumSigners, 1)
	maxAge := policy.MaxCheckpointAge
	if maxAge == 0 {
		maxAge = DefaultMaxCheckpointAge
	}
	g := b.Grant
	digest, err := g.Digest()
	if err != nil {
		return v.with(Invalid, SchemaInvalid)
	}

	// Keys supplied in the bundle are only candidates until the proofs below authenticate them.
	keys := make(map[string]bundle.KeyProof, len(b.Keys))
	for _, key := range b.Keys {
		id := key.Enrolment.Entry.KeyID
		if _, exists := keys[id]; exists {
			return v.with(Invalid, LogBindingInvalid)
		}
		keys[id] = key
	}
	if len(keys) != len(b.Signatures) {
		return v.with(Invalid, LogBindingInvalid)
	}
	fingerprints := make(map[canon.Digest]bool, len(keys))
	signerIDs := make([]string, 0, len(keys))
	keyFingerprints := make(map[string]canon.Digest, len(keys))
	for _, envelope := range b.Signatures {
		key, exists := keys[envelope.KeyID]
		entry := key.Enrolment.Entry
		if !exists || entry.Alg != envelope.Alg {
			return v.with(Invalid, SignatureInvalid)
		}
		if envelope.Alg == sig.WebAuthn && (policy.WebAuthn.RPID == "" || len(policy.WebAuthn.Origins) == 0) {
			// Without these settings a genuine passkey signature cannot be told from a forged one.
			return v.with(Unverifiable, PolicyInvalid)
		}
		if sig.Verify(envelope, entry.PublicKey, digest, policy.WebAuthn) != nil {
			return v.with(Invalid, SignatureInvalid)
		}
		fingerprint, err := sig.KeyFingerprint(entry.Alg, entry.PublicKey)
		if err != nil || fingerprints[fingerprint] {
			return v.with(Invalid, LogBindingInvalid)
		}
		fingerprints[fingerprint] = true
		keyFingerprints[entry.KeyID] = fingerprint
		signerIDs = append(signerIDs, entry.KeyID)
	}
	slices.Sort(signerIDs)

	if policy.LogOrigin == "" || policy.LogVerifierKey == "" {
		return v.with(Unverifiable, LogTrustMissing)
	}
	head, err := tlog.VerifyCheckpoint([]byte(b.Checkpoint), policy.LogOrigin, policy.LogVerifierKey)
	if err != nil {
		return v.with(Invalid, CheckpointInvalid)
	}
	age := max(at.Sub(head.Time), 0)
	seconds := int64(age / time.Second)
	v.CheckpointAgeSeconds = &seconds
	if checkProof(head, b.Organisation) != nil || checkProof(head, b.Issue) != nil {
		return v.with(Invalid, LogProofInvalid)
	}
	for _, id := range signerIDs {
		key := keys[id]
		if checkProof(head, key.Enrolment) != nil ||
			(key.Revocation != nil && checkProof(head, *key.Revocation) != nil) {
			return v.with(Invalid, LogProofInvalid)
		}
	}

	org, issue := b.Organisation.Entry, b.Issue.Entry
	if org.OrgID != g.OrgID || issue.OrgID != g.OrgID || !g.DomainsVerifiedBy(org.Domains) ||
		issue.GrantDigest != digest || !issue.IssuedAt.Equal(g.IssuedAt) ||
		!slices.Equal(issue.SignerKeyIDs, signerIDs) || issue.IssuedAt.After(head.Time) ||
		b.Organisation.Proof.Index >= b.Issue.Proof.Index {
		return v.with(Invalid, LogBindingInvalid)
	}
	v.Organisation = org.Level
	if len(b.IdentityEvidence) != 0 && canon.Sum(b.IdentityEvidence) != org.EvidenceDigest {
		return v.with(Invalid, IdentityEvidenceInvalid)
	}
	if policy.Identity != nil {
		if err := policy.Identity.VerifyIdentity(ctx, org, b.IdentityEvidence); err != nil {
			return v.with(Unverifiable, IdentityEvidenceInvalid)
		}
		v.IdentityEvidenceVerified = true
	} else {
		v.add(IdentityEvidenceUnverified)
	}
	legacyRevocations := policy.RevocationStatus == nil && (policy.Revocations != nil || policy.KeyRevocations != nil)

	// Bind every signer key to the log before reporting anything from the grant.
	for _, id := range signerIDs {
		key := keys[id]
		entry := key.Enrolment.Entry
		if entry.OrgID != g.OrgID || key.Enrolment.Proof.Index <= b.Organisation.Proof.Index ||
			key.Enrolment.Proof.Index >= b.Issue.Proof.Index {
			return v.with(Invalid, LogBindingInvalid)
		}
		if entry.AddedAt.After(g.IssuedAt) {
			return v.with(Invalid, KeyNotYetEnrolled)
		}
		if revoke := key.Revocation; revoke != nil &&
			(!tlog.SameKey(entry, revoke.Entry) || revoke.Proof.Index <= key.Enrolment.Proof.Index ||
				revoke.Entry.RevokedAt.After(head.Time)) {
			return v.with(Invalid, LogBindingInvalid)
		}
	}

	// The DNS check needs the matched targets. A target error is reported in its turn below.
	match, matchErr := g.MatchTarget(target)

	// Live DNS evidence is the only key-level check independent of the operator.
	var dnsAccepted map[canon.Digest]bool
	dnsAll := false
	if policy.KeyIdentity != nil {
		asked := org
		asked.Domains, dnsAll = identityDomains(g, match.Targets, org.Domains)
		listed := make([]canon.Digest, 0, len(signerIDs))
		for _, id := range signerIDs {
			listed = append(listed, keyFingerprints[id])
		}
		dnsAccepted = policy.KeyIdentity.VerifyKeys(ctx, asked, listed)
		for _, fingerprint := range listed {
			dnsAll = dnsAll && dnsAccepted[fingerprint]
		}
	}

	// The grant is authentic from here on, so every later answer carries these fields.
	switch {
	case dnsAll:
		v.IdentityBasis = IdentityDNSVerified
	case v.IdentityEvidenceVerified:
		v.IdentityBasis = IdentityEvidenceVerified
	default:
		v.IdentityBasis = IdentityOperatorAttested
	}
	v.Untrusted = &UntrustedText{TesterName: g.Tester.Name, Contact: g.Contact, Notes: g.Notes}
	v.Activities = slices.Clone(g.Activities)
	constraints := g.Constraints
	constraints.Flags = slices.Clone(g.Constraints.Flags)
	if constraints.Flags == nil {
		constraints.Flags = []grant.ConstraintFlag{}
	}
	v.Constraints = &constraints

	strong := 0
	member := false
	for _, id := range signerIDs {
		key := keys[id]
		assurance := SignerAssurance{KeyID: id, Level: key.Enrolment.Entry.Assurance}
		if policy.KeyIdentity != nil && !dnsAccepted[keyFingerprints[id]] && assurance.Level == tlog.SignerDomainControl {
			// A logged domain-control level that DNS no longer backs is only an operator claim.
			assurance.Level = tlog.IDPMember
			v.add(DomainControlUnverified)
		}
		if revoke := key.Revocation; revoke != nil {
			assurance.RevokedAt = revoke.Entry.RevokedAt
			if revoke.Proof.Index <= b.Issue.Proof.Index {
				v.Signers = append(v.Signers, assurance)
				return v.with(Invalid, KeyRevokedAtIssuance)
			}
		}
		if legacyRevocations && policy.KeyRevocations != nil {
			v.warn(RevocationUnverified)
			revokedAt, err := policy.KeyRevocations.KeyRevokedAt(ctx, g.OrgID, id)
			if err != nil || (!revokedAt.IsZero() && !grant.ValidInstant(revokedAt.UTC())) {
				return v.with(Unverifiable, RevocationLookupFailed)
			}
			if !revokedAt.IsZero() && (assurance.RevokedAt.IsZero() || revokedAt.Before(assurance.RevokedAt)) {
				assurance.RevokedAt = revokedAt.UTC()
			}
		}
		v.Signers = append(v.Signers, assurance)
		if !assurance.RevokedAt.IsZero() {
			if !assurance.RevokedAt.After(g.IssuedAt) {
				return v.with(Invalid, KeyRevokedAtIssuance)
			}
			v.warn(KeyRevokedAfterIssuance)
		}
		if assurance.Level == tlog.IDPMember {
			member = true
		} else {
			strong++
		}
	}

	if v.IdentityBasis == IdentityOperatorAttested {
		if policy.RequireIndependentIdentity {
			v.warn(IdentityOperatorAttestedReason)
		} else {
			v.add(IdentityOperatorAttestedReason)
		}
	}

	if len(signerIDs) < minimum {
		return v.with(Invalid, SignerCountInsufficient)
	}
	if policy.RequireStrongSigners && strong < minimum {
		return v.with(Invalid, SignerAssuranceInsufficient)
	}
	if member {
		v.warn(SignerMemberAssurance)
	}

	if knownActivity(policy.Activity) {
		v.Activity = policy.Activity
	}
	for i, selector := range g.Targets {
		basis := selector.Selector.Basis(org.Domains)
		if selector.Basis == grant.Asserted {
			basis = grant.Asserted
		}
		v.Targets = append(v.Targets, TargetBasis{Index: i, Basis: basis})
	}

	if at.Before(g.NotBefore) || at.Before(g.IssuedAt) {
		return v.with(NotYetValid, WindowNotStarted)
	}
	if !at.Before(g.NotAfter) {
		return v.with(Expired, WindowEnded)
	}
	if !g.Constraints.AllowsTime(at) {
		return v.with(NotYetValid, OutsideBusinessHours)
	}
	if matchErr != nil {
		return v.with(TargetNotInScope, TargetInvalid)
	}
	if match.MixedScript {
		v.warn(MixedScriptHostname)
	}
	if match.Excluded {
		return v.with(TargetNotInScope, TargetExcluded)
	}
	if len(match.Targets) == 0 {
		return v.with(TargetNotInScope, TargetUnmatched)
	}
	for _, i := range match.Targets {
		v.Targets[i].Matched = true
		if v.Targets[i].Basis == grant.Asserted {
			v.warn(TargetBasisAsserted)
		}
	}
	if len(match.PartialExclusions) != 0 {
		v.ExcludedSelectors = match.PartialExclusions
		return v.with(TargetPartiallyExcluded, TargetPartialExclusion)
	}

	if policy.Activity != "" {
		switch {
		case !knownActivity(policy.Activity):
			return v.with(ActivityNotAuthorised, ActivityInvalid)
		case !slices.Contains(g.Activities, policy.Activity):
			return v.with(ActivityNotAuthorised, ActivityNotListed)
		case policy.Activity == grant.DoS && slices.Contains(g.Constraints.Flags, grant.NoDoS):
			return v.with(ActivityNotAuthorised, ActivityForbidden)
		}
	}

	if head.Time.After(at.Add(maxFutureSkew)) {
		return v.with(Unverifiable, CheckpointFromFuture)
	}
	verifiedStatus := false
	switch {
	case policy.RevocationStatus != nil:
		q := RevocationQuery{V: RevocationStatusVersion, OrgID: g.OrgID, GrantDigest: digest,
			SignerKeyIDs: slices.Clone(signerIDs), From: head.Size}
		status, err := policy.RevocationStatus.LookupRevocations(ctx, q)
		var checked checkedRevocations
		if err == nil {
			q.SignerKeyIDs = signerIDs
			checked, verifiedStatus = checkRevocations(status, q, head, b.Issue, keys, at, policy)
		}
		if !verifiedStatus {
			v.warn(RevocationUnverified)
		}
		for i, id := range signerIDs {
			if revoke, ok := checked.keys[id]; ok {
				v.Signers[i].RevokedAt = revoke.Entry.RevokedAt
				if revoke.Proof.Index <= b.Issue.Proof.Index || !revoke.Entry.RevokedAt.After(g.IssuedAt) {
					return v.with(Invalid, KeyRevokedAtIssuance)
				}
				v.warn(KeyRevokedAfterIssuance)
			}
		}
		// A proved revocation is final, even if the verifier's clock is behind the log's.
		if checked.grant != nil {
			return v.with(Revoked, GrantRevoked)
		}
	case legacyRevocations && policy.Revocations != nil:
		v.warn(RevocationUnverified)
		revokedAt, err := policy.Revocations.GrantRevokedAt(ctx, g.OrgID, digest)
		if err != nil || (!revokedAt.IsZero() && !grant.ValidInstant(revokedAt.UTC())) {
			return v.with(Unverifiable, RevocationLookupFailed)
		}
		if !revokedAt.IsZero() && !revokedAt.After(at) {
			return v.with(Revoked, GrantRevoked)
		}
	default:
		v.add(RevocationUnchecked)
	}
	if !verifiedStatus && age > maxAge {
		return v.with(Unverifiable, CheckpointStale)
	}

	switch {
	case proof != nil:
		if !VerifyTesterProof(g.Tester.PublicKey, *proof) {
			return v.with(Invalid, TesterProofInvalid)
		}
		v.TesterBound = true
	case policy.RequireTester:
		return v.with(TesterNotBound, TesterProofRequired)
	default:
		v.add(TesterUnbound)
	}
	if v.Status == "" {
		v.Status = Valid
	}
	return v
}

func knownActivity(a grant.Activity) bool {
	switch a {
	case grant.Recon, grant.VulnScan, grant.Exploit, grant.SocialEngineering,
		grant.Physical, grant.DoS, grant.CredentialAttacks, grant.PostExploitation:
		return true
	}
	return false
}

// identityDomains returns the logged domains whose DNS records may vouch for
// the signer keys, and whether listing every key there earns dns-verified.
// With matched org-domain targets these are the domains that cover all of them.
func identityDomains(g grant.Grant, matched []int, logged []string) ([]string, bool) {
	var selectors []grant.Selector
	for _, i := range matched {
		selector := g.Targets[i].Selector
		if g.Targets[i].Basis == grant.OrgDomain && selector.Basis(logged) == grant.OrgDomain {
			selectors = append(selectors, selector)
		}
	}
	if len(selectors) == 0 {
		// Several domains and no target to choose by: no single owner is proved.
		return slices.Clone(logged), len(logged) == 1
	}
	var covering []string
	for _, domain := range logged {
		if !slices.ContainsFunc(selectors, func(s grant.Selector) bool {
			return s.Basis([]string{domain}) != grant.OrgDomain
		}) {
			covering = append(covering, domain)
		}
	}
	return covering, len(covering) != 0
}

func checkProof(head tlog.Head, proved bundle.EntryProof) error {
	return tlog.VerifyInclusion(head, proved.Entry, proved.Proof)
}
