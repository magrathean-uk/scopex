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
	b, digest, err := bundle.DecodeWithDigest(wire)
	if err != nil {
		return malformed()
	}
	return verifyBundle(ctx, b, digest, target, at, policy, proof)
}

// Verify checks a typed bundle for one concrete target. For untrusted wire
// input, use VerifyBytes or decode with bundle.Decode first.
func Verify(ctx context.Context, b bundle.Bundle, target string, at time.Time, policy Policy, proof *TesterProof) Verdict {
	digest, err := b.GrantDigest()
	if err != nil {
		return malformed()
	}
	return verifyBundle(ctx, b, digest, target, at, policy, proof)
}

func malformed() Verdict {
	return Verdict{V: VerdictVersion, Status: Invalid, Reasons: []Reason{SchemaInvalid}}
}

// verifyBundle takes a bundle that is already valid by its schema, and the
// digest of its grant.
func verifyBundle(ctx context.Context, b bundle.Bundle, digest canon.Digest, target string, at time.Time, policy Policy, proof *TesterProof) Verdict {
	v := Verdict{V: VerdictVersion}
	if !grant.ValidInstant(at.UTC()) || policy.MinimumSigners < 0 ||
		policy.MinimumSigners > sig.MaxSignatures || policy.MaxCheckpointAge < 0 || policy.MaxRevocationAge < 0 ||
		policy.MaxWitnessAge < 0 {
		return v.with(Unverifiable, PolicyInvalid)
	}
	minimum := max(policy.MinimumSigners, 1)
	maxAge := policy.MaxCheckpointAge
	if maxAge == 0 {
		maxAge = DefaultMaxCheckpointAge
	}
	g := b.Grant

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
		if sig.Verify(envelope, entry.PublicKey, sig.GrantPurpose(g.V), digest, policy.WebAuthn) != nil {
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
	// A version 1 grant names no log. A later one is good only in the log that
	// its signers saw, because a revocation there would not reach another log.
	if g.V != grant.LegacyVersion && g.LogOrigin != policy.LogOrigin {
		return v.with(Invalid, LogOriginMismatch)
	}
	if policy.Witnesses == nil {
		v.add(WitnessUnchecked)
	} else if !witnessed(b, at, policy) {
		return v.with(Unverifiable, WitnessQuorumUnmet)
	}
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
	var dns KeyIdentityResult
	dnsAll := false
	if policy.KeyIdentity != nil {
		asked := org
		asked.Domains, dnsAll = identityDomains(g, match.Targets, org.Domains)
		listed := make([]canon.Digest, 0, len(signerIDs))
		for _, id := range signerIDs {
			listed = append(listed, keyFingerprints[id])
		}
		dns = policy.KeyIdentity.VerifyKeys(ctx, asked, listed)
		for _, fingerprint := range listed {
			if !dns.Accepted[fingerprint] {
				dnsAll = false
				if dns.Failed {
					v.add(IdentityLookupFailed)
				}
			}
		}
	}
	if org.Level == tlog.DomainControl && !dnsAll {
		v.add(DomainControlUnverified)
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

	// refuse ends the verification before anybody was asked about a revocation of
	// the grant, and says so.
	refuse := func(status Status, reason Reason) Verdict {
		if !slices.Contains(v.Reasons, RevocationUnverified) {
			v.add(RevocationUnchecked)
		}
		return v.with(status, reason)
	}

	strong := 0
	undecided := 0 // domain-control keys that a failed DNS lookup left open
	for _, id := range signerIDs {
		key := keys[id]
		assurance := SignerAssurance{KeyID: id, Level: key.Enrolment.Entry.Assurance}
		inDNS := dns.Accepted[keyFingerprints[id]]
		if !inDNS && assurance.Level == tlog.SignerDomainControl {
			// A logged domain-control level that DNS does not back, or that nobody
			// looked up, is only an operator claim.
			assurance.Level = tlog.IDPMember
			v.add(DomainControlUnverified)
			if dns.Failed {
				undecided++
			}
		}
		if !inDNS && dns.Published {
			v.warn(KeyNotInDNS)
		}
		if revoke := key.Revocation; revoke != nil {
			assurance.RevokedAt = revoke.Entry.RevokedAt
			if revoke.Proof.Index <= b.Issue.Proof.Index {
				v.Signers = append(v.Signers, assurance)
				return refuse(Invalid, KeyRevokedAtIssuance)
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
				return refuse(Invalid, KeyRevokedAtIssuance)
			}
			v.warn(KeyRevokedAfterIssuance)
		}
		if assurance.Level != tlog.IDPMember {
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
		return refuse(Invalid, SignerCountInsufficient)
	}
	if strong < minimum {
		if policy.RequireStrongSigners {
			if strong+undecided >= minimum {
				return refuse(Unverifiable, SignerAssuranceInsufficient)
			}
			return refuse(Invalid, SignerAssuranceInsufficient)
		}
		// Signatures of members beside enough stronger ones do no harm.
		v.warn(SignerMemberAssurance)
	}

	if policy.Activity.Known() {
		v.Activity = policy.Activity
	}
	for i, selector := range g.Targets {
		basis := selector.Selector.Basis(org.Domains)
		if selector.Basis == grant.Asserted {
			basis = grant.Asserted
		}
		v.Targets = append(v.Targets, TargetBasis{Index: i, Basis: basis})
	}

	// Ask about a revocation before anything that depends on the time or the
	// target, so that a revoked grant is never answered with "wait" or "try
	// another target".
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
			if !checked.signed {
				v.add(RevocationSignatureUnverified)
			}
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
		v.warn(RevocationUnchecked)
	}

	if at.Before(g.NotBefore) || at.Before(g.IssuedAt) {
		return v.with(NotYetValid, WindowNotStarted)
	}
	if !at.Before(g.NotAfter) {
		return v.with(Expired, WindowEnded)
	}
	allowed, known := g.Constraints.AllowsTime(at)
	if !known {
		return v.with(Unverifiable, TimezoneUnknown)
	}
	if !allowed {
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
	if len(match.ExclusionsBelow) != 0 {
		v.ExcludedSelectors = match.ExclusionsBelow
		v.add(ExclusionBelowTarget)
	}

	switch {
	case policy.Activity == "":
		v.add(ActivityUnchecked)
	case !policy.Activity.Known():
		return v.with(ActivityNotAuthorised, ActivityInvalid)
	case !slices.Contains(g.Activities, policy.Activity):
		return v.with(ActivityNotAuthorised, ActivityNotListed)
	case policy.Activity == grant.DoS && slices.Contains(g.Constraints.Flags, grant.NoDoS):
		return v.with(ActivityNotAuthorised, ActivityForbidden)
	}

	if head.Time.After(at.Add(maxFutureSkew)) {
		return v.with(Unverifiable, CheckpointFromFuture)
	}
	if !verifiedStatus && age > maxAge {
		return v.with(Unverifiable, CheckpointStale)
	}

	switch {
	case proof != nil:
		if !VerifyTesterProof(g.Tester.PublicKey, *proof, digest, target) {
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

// witnessed reports whether the policy's witnesses cosigned the bundle's
// checkpoint, recently enough. A quorum of nobody gives no time and proves
// nothing.
func witnessed(b bundle.Bundle, at time.Time, policy Policy) bool {
	cosignedBy, err := policy.Witnesses.VerifyWitnesses([]byte(b.Checkpoint), b.Cosignatures)
	if err != nil || cosignedBy.IsZero() {
		return false
	}
	return policy.MaxWitnessAge == 0 ||
		(at.Sub(cosignedBy) <= policy.MaxWitnessAge && !cosignedBy.After(at.Add(maxFutureSkew)))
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
