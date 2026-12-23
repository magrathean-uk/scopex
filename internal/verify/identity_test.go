package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type fakeTXT struct {
	records map[string][]string
	names   []string
	block   bool
}

func (r *fakeTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.names = append(r.names, name)
	if r.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if txt, ok := r.records[name]; ok {
		return txt, nil
	}
	return nil, errors.New("no such host")
}

func signerRecord(t *testing.T, f fixture) string {
	t.Helper()
	entry := f.bundle.Keys[0].Enrolment.Entry
	fp, err := sig.KeyFingerprint(entry.Alg, entry.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return DNSKeyRecordPrefix + base64.StdEncoding.EncodeToString(fp[:])
}

// F2: an operator-minted domain-control key must not pass RequireStrongSigners
// once the verifier checks DNS itself.
func TestDNSIdentityDowngradesUnbackedDomainControl(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	f.policy.RequireStrongSigners = true
	resolver := &fakeTXT{records: map[string][]string{"_scopex.example.test.": {"scopex-key=AAAA", "unrelated"}}}
	f.policy.KeyIdentity = DNSIdentity{Resolver: resolver}
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Invalid || !hasReason(v, SignerAssuranceInsufficient) || !hasReason(v, DomainControlUnverified) ||
		v.Signers[0].Level != tlog.IDPMember || v.IdentityBasis != IdentityOperatorAttested {
		t.Fatalf("unbacked domain-control key: %+v", v)
	}
	if len(resolver.names) != 1 || resolver.names[0] != "_scopex.example.test." {
		t.Fatalf("looked up %q", resolver.names)
	}

	f.policy.RequireStrongSigners = false
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, SignerMemberAssurance) {
		t.Fatalf("downgraded key without strong policy: %+v", v)
	}
}

func TestDNSIdentityAcceptsListedKey(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	f.policy.RequireStrongSigners, f.policy.RequireIndependentIdentity = true, true
	resolver := &fakeTXT{records: map[string][]string{"_scopex.example.test.": {"other", " " + signerRecord(t, f) + " "}}}
	f.policy.KeyIdentity = DNSIdentity{Resolver: resolver}
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Valid || v.IdentityBasis != IdentityDNSVerified || v.Signers[0].Level != tlog.SignerDomainControl ||
		hasReason(v, IdentityOperatorAttestedReason) {
		t.Fatalf("listed key: %+v", v)
	}
}

// A key listed only under a logged domain that does not cover the target says
// nothing about the target's owner.
func TestDNSIdentityFollowsTheTargetDomain(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.SignerDomainControl, noKeyRevocation, false)
	log := honestLog(f)
	log.entries[0].Domains = []string{"example.test", "other.test"}
	b, _ := log.build(t, f)
	f.policy.RequireIndependentIdentity = true
	record := []string{signerRecord(t, f)}
	const covering, unrelated = "_scopex.example.test.", "_scopex.other.test."
	for _, tc := range []struct {
		name    string
		target  string
		records map[string][]string
		status  Status
		basis   IdentityBasis
		level   tlog.SignerAssurance
		lookups int
	}{
		{"unrelated domain", allowedTarget, map[string][]string{unrelated: record},
			ValidWithWarnings, IdentityOperatorAttested, tlog.IDPMember, 1},
		{"covering domain", allowedTarget, map[string][]string{covering: record},
			Valid, IdentityDNSVerified, tlog.SignerDomainControl, 1},
		{"no org-domain target", "192.0.2.5", map[string][]string{covering: record, unrelated: record},
			ValidWithWarnings, IdentityOperatorAttested, tlog.SignerDomainControl, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &fakeTXT{records: tc.records}
			policy := f.policy
			policy.KeyIdentity = DNSIdentity{Resolver: resolver}
			v := Verify(t.Context(), b, tc.target, fixtureTime, policy, nil)
			if v.Status != tc.status || v.IdentityBasis != tc.basis || v.Signers[0].Level != tc.level ||
				hasReason(v, DomainControlUnverified) != (tc.level == tlog.IDPMember) {
				t.Fatalf("got %+v", v)
			}
			if len(resolver.names) != tc.lookups || resolver.names[0] != covering {
				t.Fatalf("looked up %q", resolver.names)
			}
		})
	}
	if len(b.Organisation.Entry.Domains) != 2 {
		t.Fatal("the check changed the bundle's organisation entry")
	}
}

func TestOperatorAttestedIdentity(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Valid || v.IdentityBasis != IdentityOperatorAttested || !hasReason(v, IdentityOperatorAttestedReason) {
		t.Fatalf("default policy: %+v", v)
	}
	f.policy.RequireIndependentIdentity = true
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, IdentityOperatorAttestedReason) {
		t.Fatalf("independent identity required: %+v", v)
	}
	f.policy.Identity = acceptIdentity{}
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Valid || v.IdentityBasis != IdentityEvidenceVerified {
		t.Fatalf("verified evidence: %+v", v)
	}
}

type acceptIdentity struct{}

func (acceptIdentity) VerifyIdentity(context.Context, tlog.Entry, []byte) error { return nil }

func TestDNSIdentityTimesOut(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	f.policy.KeyIdentity = DNSIdentity{Resolver: &fakeTXT{block: true}, Timeout: 20 * time.Millisecond}
	start := time.Now()
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if time.Since(start) > 2*time.Second || v.Status != ValidWithWarnings || !hasReason(v, DomainControlUnverified) {
		t.Fatalf("hung resolver: %+v after %v", v, time.Since(start))
	}
}
