package verify

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// fakeTXT answers from records. A name in broken fails, and one in silent gets
// no answer until the limit has passed.
type fakeTXT struct {
	records        map[string][]string
	broken, silent []string

	mu    sync.Mutex
	names []string
}

func (r *fakeTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.mu.Lock()
	r.names = append(r.names, name)
	r.mu.Unlock()
	if slices.Contains(r.silent, name) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if slices.Contains(r.broken, name) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if txt, ok := r.records[name]; ok {
		return txt, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

const fixtureName = "_scopex.example.test."

func signerFingerprint(t *testing.T, f fixture) canon.Digest {
	t.Helper()
	entry := f.bundle.Keys[0].Enrolment.Entry
	fp, err := sig.KeyFingerprint(entry.Alg, entry.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func dnsRecord(fingerprint canon.Digest) string {
	return DNSKeyRecordPrefix + base64.StdEncoding.EncodeToString(fingerprint[:])
}

func signerRecord(t *testing.T, f fixture) string {
	t.Helper()
	return dnsRecord(signerFingerprint(t, f))
}

// An operator-minted domain-control key must not pass RequireStrongSigners
// once the verifier checks DNS itself.
func TestDNSIdentityDowngradesUnbackedDomainControl(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	f.policy.RequireStrongSigners = true
	resolver := &fakeTXT{records: map[string][]string{fixtureName: {"scopex-key=AAAA", "unrelated"}}}
	f.policy.KeyIdentity = DNSIdentity{Resolver: resolver}
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Invalid || !hasReason(v, SignerAssuranceInsufficient) || !hasReason(v, DomainControlUnverified) ||
		hasReason(v, KeyNotInDNS) || hasReason(v, IdentityLookupFailed) ||
		v.Signers[0].Level != tlog.IDPMember || v.IdentityBasis != IdentityOperatorAttested {
		t.Fatalf("unbacked domain-control key: %+v", v)
	}
	if len(resolver.names) != 1 || resolver.names[0] != fixtureName {
		t.Fatalf("looked up %q", resolver.names)
	}

	f.policy.RequireStrongSigners = false
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, SignerMemberAssurance) {
		t.Fatalf("downgraded key without strong policy: %+v", v)
	}
}

// Without a DNS check of the verifier's own, a logged domain-control level is
// only what the operator says.
func TestDomainControlNeedsACheck(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, DomainControlUnverified) || !hasReason(v, SignerMemberAssurance) ||
		v.Signers[0].Level != tlog.IDPMember {
		t.Errorf("signer level without a DNS check: %+v", v)
	}
	f.policy.RequireStrongSigners = true
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Invalid || !hasReason(v, SignerAssuranceInsufficient) {
		t.Errorf("unchecked level counted as strong: %+v", v)
	}

	admin := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	log := admin.log.with()
	log.entries[0].Method, log.entries[0].Level = tlog.DNS, tlog.DomainControl
	b := log.build(t, admin)
	policy := admin.policy
	policy.RevocationStatus = log.status(t, fixtureTime)
	v = Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Valid || v.Organisation != tlog.DomainControl || !hasReason(v, DomainControlUnverified) {
		t.Errorf("organisation level without a DNS check: %+v", v)
	}
	policy.KeyIdentity = DNSIdentity{Resolver: &fakeTXT{records: map[string][]string{fixtureName: {signerRecord(t, admin)}}}}
	v = Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Valid || hasReason(v, DomainControlUnverified) {
		t.Errorf("organisation level with a listed key: %+v", v)
	}
}

func TestDNSIdentityAcceptsListedKey(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	f.policy.RequireStrongSigners, f.policy.RequireIndependentIdentity = true, true
	other := dnsRecord(canon.Sum([]byte("another key")))
	resolver := &fakeTXT{records: map[string][]string{fixtureName: {"other", other, " " + signerRecord(t, f) + " "}}}
	f.policy.KeyIdentity = DNSIdentity{Resolver: resolver}
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Valid || v.IdentityBasis != IdentityDNSVerified || v.Signers[0].Level != tlog.SignerDomainControl ||
		hasReason(v, IdentityOperatorAttestedReason) || hasReason(v, KeyNotInDNS) || hasReason(v, DomainControlUnverified) {
		t.Fatalf("listed key: %+v", v)
	}
}

// An admin key that only the operator vouches for is accepted unless the
// verifier requires independent identity, or the organisation publishes keys
// and this one is not among them.
func TestAdminKeyMissingFromDNS(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	other := dnsRecord(canon.Sum([]byte("another key")))
	for _, tc := range []struct {
		name        string
		resolver    *fakeTXT
		independent bool
		status      Status
		contradicts bool
	}{
		{"nothing published", &fakeTXT{}, false, Valid, false},
		{"nothing published, independent identity required", &fakeTXT{}, true, ValidWithWarnings, false},
		{"no key record", &fakeTXT{records: map[string][]string{fixtureName: {"v=spf1 -all", "scopex-key=AAAA"}}}, false, Valid, false},
		{"other key published", &fakeTXT{records: map[string][]string{fixtureName: {other}}}, false, ValidWithWarnings, true},
		{"lookup failed", &fakeTXT{broken: []string{fixtureName}}, false, Valid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.RequireIndependentIdentity = tc.independent
			policy.KeyIdentity = DNSIdentity{Resolver: tc.resolver}
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
			if v.Status != tc.status || hasReason(v, KeyNotInDNS) != tc.contradicts ||
				hasReason(v, IdentityLookupFailed) != (len(tc.resolver.broken) != 0) ||
				v.IdentityBasis != IdentityOperatorAttested || !hasReason(v, IdentityOperatorAttestedReason) {
				t.Fatalf("got %+v", v)
			}
		})
	}
}

// A key listed only under a logged domain that does not cover the target says
// nothing about the target's owner.
func TestDNSIdentityFollowsTheTargetDomain(t *testing.T) {
	f := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	log := f.log.with()
	log.entries[0].Domains = []string{"example.test", "other.test"}
	b := log.build(t, f)
	f.policy.RevocationStatus = log.status(t, fixtureTime)
	f.policy.RequireIndependentIdentity = true
	record := []string{signerRecord(t, f)}
	const covering, unrelated = fixtureName, "_scopex.other.test."
	for _, tc := range []struct {
		name    string
		target  string
		records map[string][]string
		status  Status
		basis   IdentityBasis
		level   tlog.SignerAssurance
		lookups []string
	}{
		{"unrelated domain", allowedTarget, map[string][]string{unrelated: record},
			ValidWithWarnings, IdentityOperatorAttested, tlog.IDPMember, []string{covering}},
		{"covering domain", allowedTarget, map[string][]string{covering: record},
			Valid, IdentityDNSVerified, tlog.SignerDomainControl, []string{covering}},
		{"no org-domain target", "192.0.2.5", map[string][]string{covering: record, unrelated: record},
			ValidWithWarnings, IdentityOperatorAttested, tlog.SignerDomainControl, []string{covering, unrelated}},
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
			slices.Sort(resolver.names)
			if !slices.Equal(resolver.names, tc.lookups) {
				t.Fatalf("looked up %q", resolver.names)
			}
		})
	}
	if len(b.Organisation.Entry.Domains) != 2 {
		t.Fatal("the check changed the bundle's organisation entry")
	}
}

// The operator chooses the domains that it logs. Logging a host instead of the
// organisation's domain must not hide the keys that the organisation publishes,
// and a record above the logged domain proves nothing in the key's favour.
func TestDNSIdentityAsksParentDomains(t *testing.T) {
	const logged = "ok.example.test"
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.OrgDomains = []string{logged}
		g.Targets = []grant.Target{{Selector: grant.Selector{Type: grant.Domain, Domain: logged}, Basis: grant.OrgDomain}}
	})
	f.log = f.log.with()
	f.log.entries[0].Domains = []string{logged}
	b := f.log.build(t, f)
	f.policy.RevocationStatus = f.log.status(t, fixtureTime)
	const own = "_scopex." + logged + "."
	signer, other := signerRecord(t, f), dnsRecord(canon.Sum([]byte("another key")))
	for _, tc := range []struct {
		name     string
		resolver *fakeTXT
		status   Status
		basis    IdentityBasis
		reason   Reason
	}{
		{"other key above", &fakeTXT{records: map[string][]string{fixtureName: {other}}},
			ValidWithWarnings, IdentityOperatorAttested, KeyNotInDNS},
		{"signing key above", &fakeTXT{records: map[string][]string{fixtureName: {other, signer}}},
			Valid, IdentityOperatorAttested, ""},
		{"signing key at the logged domain", &fakeTXT{records: map[string][]string{own: {signer}, fixtureName: {other}}},
			Valid, IdentityDNSVerified, ""},
		{"lookup above failed", &fakeTXT{broken: []string{fixtureName}},
			Valid, IdentityOperatorAttested, IdentityLookupFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.KeyIdentity = DNSIdentity{Resolver: tc.resolver}
			v := Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
			if v.Status != tc.status || v.IdentityBasis != tc.basis ||
				hasReason(v, KeyNotInDNS) != (tc.reason == KeyNotInDNS) ||
				hasReason(v, IdentityLookupFailed) != (tc.reason == IdentityLookupFailed) {
				t.Fatalf("got %+v", v)
			}
			slices.Sort(tc.resolver.names)
			if !slices.Equal(tc.resolver.names, []string{fixtureName, own}) {
				t.Fatalf("looked up %q", tc.resolver.names)
			}
		})
	}
}

// A long name must neither cost lookups without end nor push out the
// registrable domain, and what was not asked is not proved to be absent.
func TestDNSIdentityLimitsParentLookups(t *testing.T) {
	resolver := &fakeTXT{records: map[string][]string{fixtureName: {dnsRecord(canon.Sum([]byte("another key")))}}}
	got := DNSIdentity{Resolver: resolver}.VerifyKeys(t.Context(),
		tlog.Entry{Domains: []string{strings.Repeat("a.", 100) + "example.test"}}, []canon.Digest{canon.Sum(nil)})
	if !got.Published || !got.Failed || len(resolver.names) != 1+maxParentLookups {
		t.Fatalf("got %+v after %d lookups", got, len(resolver.names))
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

// A resolver outage says nothing about the grant, so a strict policy must not
// answer with the status of a forgery. It still denies.
func TestDNSFailureIsNotAMissingKey(t *testing.T) {
	domainControl := makeFixture(t, tlog.SignerDomainControl, noKeyRevocation)
	member := makeFixture(t, tlog.IDPMember, noKeyRevocation)
	for _, tc := range []struct {
		name     string
		f        fixture
		resolver TXTResolver
		strong   bool
		status   Status
	}{
		{"server failure", domainControl, &fakeTXT{broken: []string{fixtureName}}, false, ValidWithWarnings},
		{"server failure, strong signers required", domainControl, &fakeTXT{broken: []string{fixtureName}}, true, Unverifiable},
		{"no answer, strong signers required", domainControl, &fakeTXT{silent: []string{fixtureName}}, true, Unverifiable},
		{"no resolver, strong signers required", domainControl, nil, true, Unverifiable},
		// DNS could not have helped: the log itself claims no more than a member.
		{"member key, strong signers required", member, &fakeTXT{broken: []string{fixtureName}}, true, Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := tc.f.policy
			policy.RequireStrongSigners = tc.strong
			policy.KeyIdentity = DNSIdentity{Resolver: tc.resolver, Timeout: 20 * time.Millisecond}
			start := time.Now()
			v := VerifyBytes(t.Context(), tc.f.wire, allowedTarget, fixtureTime, policy, nil)
			if v.Status != tc.status || !hasReason(v, IdentityLookupFailed) || hasReason(v, KeyNotInDNS) ||
				hasReason(v, SignerAssuranceInsufficient) != tc.strong || time.Since(start) > 2*time.Second {
				t.Fatalf("got %+v after %v", v, time.Since(start))
			}
		})
	}
}

// One name server that does not answer must not hide the records of the others.
func TestSlowDomainDoesNotHideTheOthers(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	fingerprint, missing := signerFingerprint(t, f), canon.Sum([]byte("another key"))
	resolver := &fakeTXT{silent: []string{"_scopex.slow.test."},
		records: map[string][]string{fixtureName: {dnsRecord(fingerprint)}}}
	got := DNSIdentity{Resolver: resolver, Timeout: 200 * time.Millisecond}.VerifyKeys(t.Context(),
		tlog.Entry{Domains: []string{"slow.test", "example.test"}}, []canon.Digest{fingerprint, missing})
	if !got.Accepted[fingerprint] || got.Accepted[missing] || !got.Published || !got.Failed {
		t.Fatalf("got %+v", got)
	}
}

// heldTXT ignores the context and answers only once it is released.
type heldTXT struct {
	fakeTXT
	release chan struct{}
}

func (r *heldTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	records, err := r.fakeTXT.LookupTXT(ctx, name)
	<-r.release
	return records, err
}

// Once the check is cancelled or out of time, the lookups under way must not be
// followed by new ones, and what was not asked counts as failed.
func TestDNSIdentityStopsAskingWhenItEnds(t *testing.T) {
	const domains = maxDNSLookups + 8
	key := canon.Sum([]byte("key"))
	org, records := tlog.Entry{}, make(map[string][]string)
	for i := range domains {
		domain := fmt.Sprintf("org%d.test", i)
		org.Domains = append(org.Domains, domain)
		records["_scopex."+domain+"."] = []string{dnsRecord(key)}
	}
	for _, tc := range []struct {
		name  string
		end   func(cancel func()) // Ends the check while its first lookups wait.
		asked int
	}{
		{"cancelled", func(cancel func()) { cancel() }, maxDNSLookups},
		{"out of time", func(func()) { time.Sleep(DefaultDNSTimeout) }, maxDNSLookups},
		{"uninterrupted", nil, domains},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				resolver := &heldTXT{fakeTXT{records: records}, make(chan struct{})}
				done := make(chan KeyIdentityResult, 1)
				go func() { done <- DNSIdentity{Resolver: resolver}.VerifyKeys(ctx, org, []canon.Digest{key}) }()
				synctest.Wait()
				if len(resolver.names) != maxDNSLookups || len(done) != 0 {
					t.Fatalf("%d lookups under way, %d results", len(resolver.names), len(done))
				}
				if tc.end != nil {
					tc.end(cancel)
					synctest.Wait()
					if len(done) != 1 {
						t.Error("the check waits for a resolver that ignores its end")
					}
				}
				close(resolver.release)
				got, whole := <-done, tc.end == nil
				synctest.Wait()
				if len(resolver.names) != tc.asked {
					t.Errorf("%d lookups, want %d", len(resolver.names), tc.asked)
				}
				if got.Failed == whole || got.Published != whole || got.Accepted[key] != whole {
					t.Errorf("got %+v", got)
				}
			})
		})
	}
}

func TestMemoiseAsksOncePerInput(t *testing.T) {
	if Memoise(nil) != nil {
		t.Fatal("no verifier became a verifier: the policy would claim a check that never ran")
	}
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	resolver := &fakeTXT{records: map[string][]string{fixtureName: {signerRecord(t, f)}}}
	f.policy.KeyIdentity = Memoise(DNSIdentity{Resolver: resolver})
	for range 3 {
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
		if v.Status != Valid || v.IdentityBasis != IdentityDNSVerified {
			t.Fatalf("got %+v", v)
		}
	}
	if len(resolver.names) != 1 {
		t.Fatalf("looked up %q", resolver.names)
	}
	other := canon.Sum([]byte("another key"))
	got := f.policy.KeyIdentity.VerifyKeys(t.Context(), f.bundle.Organisation.Entry, []canon.Digest{other})
	if got.Accepted[other] || len(resolver.names) != 2 {
		t.Fatalf("another key got the answer for the first one: %+v", got)
	}
}
