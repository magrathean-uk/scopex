package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func TestURLExclusionOverlapsHostQuery(t *testing.T) {
	exclusions := []grant.Exclusion{
		{Type: grant.URL, Scheme: "https", Host: "admin.example.test", PathPrefix: "/"},
		{Type: grant.URL, Scheme: "http", Host: "admin.example.test", Port: 8080, PathPrefix: "/private"},
		{Type: grant.URL, Scheme: "http", Host: "192.0.2.5", Port: 8080, PathPrefix: "/"},
		{Type: grant.URL, Scheme: "http", Host: "outside.test", PathPrefix: "/"},
	}
	f := makeFixture(t, tlog.IDPAdmin, 25*time.Minute, func(g *grant.Grant) { g.Exclusions = exclusions })
	for _, tc := range []struct{ query, status string }{
		{"ADMIN.example.test.", "target-partially-excluded"},
		{"::ffff:192.0.2.5", "target-partially-excluded"},
		{"https://admin.example.test/", "target-not-in-scope"},
		{"http://192.0.2.5:8080/", "target-not-in-scope"},
		{"outside.test", "target-not-in-scope"},
	} {
		t.Run(tc.query, func(t *testing.T) {
			v := VerifyBytes(t.Context(), f.wire, tc.query, fixtureTime, f.policy, nil)
			if string(v.Status) != tc.status {
				t.Fatalf("got %s, want %s", v.Status, tc.status)
			}
			if v.Status == TargetPartiallyExcluded {
				want := exclusions[:2]
				if tc.query == "::ffff:192.0.2.5" {
					want = exclusions[2:3]
				}
				if !slices.Equal(v.ExcludedSelectors, want) || !hasReason(v, TargetPartialExclusion) {
					t.Fatalf("wrong partial exclusions: %+v", v)
				}
			}
		})
	}
}

func TestVerification(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	ctx := context.Background()
	require := func(v Verdict, status Status, reason Reason) {
		t.Helper()
		if v.Status != status || (reason != "" && !hasReason(v, reason)) {
			t.Fatalf("got %s %v, want %s with %s", v.Status, v.Reasons, status, reason)
		}
	}
	v := VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, f.policy, nil)
	require(v, Valid, "")
	if v.TesterBound || v.CheckpointAgeSeconds == nil || *v.CheckpointAgeSeconds != 0 ||
		len(v.Targets) != 2 || !v.Targets[0].Matched || v.Targets[1].Matched ||
		v.Untrusted == nil || v.Untrusted.Notes != f.bundle.Grant.Notes {
		t.Fatalf("unexpected successful verdict: %+v", v)
	}
	// The decoder's digest must be the digest of the typed grant.
	fromBytes, err1 := canon.Marshal(v)
	typed, err2 := canon.Marshal(Verify(ctx, f.bundle, allowedTarget, fixtureTime, f.policy, nil))
	if err1 != nil || err2 != nil || !bytes.Equal(fromBytes, typed) {
		t.Fatalf("typed and wire verification differ:\n%s\n%s", typed, fromBytes)
	}
	require(VerifyBytes(ctx, append([]byte("\n"), f.wire...), allowedTarget, fixtureTime, f.policy, nil), Valid, "")
	require(VerifyBytes(ctx, f.wire, "excluded.example.test", fixtureTime, f.policy, nil), TargetNotInScope, TargetExcluded)
	require(VerifyBytes(ctx, f.wire, "deep.ok.example.test", fixtureTime, f.policy, nil), TargetNotInScope, TargetUnmatched)
	require(VerifyBytes(ctx, f.wire, "https://pаypal.example.test/", fixtureTime, f.policy, nil), ValidWithWarnings, MixedScriptHostname)
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime.Add(-2*time.Minute), f.policy, nil), NotYetValid, WindowNotStarted)
	require(VerifyBytes(ctx, f.wire, allowedTarget, f.bundle.Grant.NotAfter, f.policy, nil), Expired, WindowEnded)
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime.Add(25*time.Hour), f.policy, nil), Unverifiable, CheckpointStale)
	differentOrigin := f.policy
	differentOrigin.LogOrigin = "different.example"
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, differentOrigin, nil), Invalid, CheckpointInvalid)

	policy := f.policy
	policy.RevocationStatus = nil
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), ValidWithWarnings, RevocationUnchecked)
	policy.Revocations = testRevocations{at: fixtureTime}
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Revoked, GrantRevoked)
	policy.Revocations = testRevocations{err: errors.New("private remote error")}
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Unverifiable, RevocationLookupFailed)
	policy = f.policy
	policy.MinimumSigners = 2
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Invalid, SignerCountInsufficient)
	policy.MinimumSigners = 1
	policy.RequireTester = true
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), TesterNotBound, TesterProofRequired)
	tampered := bytes.Replace(f.wire, []byte("Fixture Tester"), []byte("Untrusted Tester"), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SignatureInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"grant":{`), []byte(`"grant": { `), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"checkpoint":`), []byte(`"extra":0,"checkpoint":`), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"checkpoint":`), []byte(`"checkpoint":"","checkpoint":`), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	for _, entry := range makeFixtureWithRevocations(t, tlog.IDPAdmin, 25*time.Minute, true).log.entries {
		leaf, err := entry.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"Fixture Tester", "excluded.example.test", "192.0.2.0/24",
			"not_before", "not_after", "Private", "soc@example.test"} {
			if bytes.Contains(leaf, []byte(private)) {
				t.Errorf("private grant data appeared in a public leaf: %s", private)
			}
		}
	}
}

func TestTesterProofBindsVerifierGrantAndTarget(t *testing.T) {
	const audience = "https://verifier.example.test"
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	f.policy.RequireTester = true
	digest := f.bundle.Issue.Entry.GrantDigest
	nonce, err := NewTesterNonce()
	if err != nil {
		t.Fatal(err)
	}
	var otherNonce TesterNonce
	copy(otherNonce[:], nonce[1:])
	prove := func(nonce TesterNonce, audience string, digest canon.Digest, target string) TesterProof {
		return TesterProof{ExpectedNonce: nonce, Audience: audience,
			Signature: ed25519.Sign(f.tester, TesterMessage(nonce, audience, digest, target))}
	}
	for _, tc := range []struct {
		name  string
		proof TesterProof
		bound bool
	}{
		{"this verifier, grant and target", prove(nonce, audience, digest, allowedTarget), true},
		{"another nonce", prove(otherNonce, audience, digest, allowedTarget), false},
		{"another verifier", prove(nonce, "https://other.example.test", digest, allowedTarget), false},
		{"another grant", prove(nonce, audience, canon.Sum([]byte("another grant")), allowedTarget), false},
		{"another target", prove(nonce, audience, digest, allowedTarget+"/users"), false},
		{"nonce alone, as in version 1", TesterProof{ExpectedNonce: nonce, Audience: audience,
			Signature: ed25519.Sign(f.tester, append([]byte("scopex tester proof v1\x00"), nonce[:]...))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The verifier knows its own nonce and name, whatever the peer signed.
			proof := tc.proof
			proof.ExpectedNonce, proof.Audience = nonce, audience
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, &proof)
			if tc.bound {
				if v.Status != Valid || !v.TesterBound {
					t.Fatalf("tester proof failed to bind: %+v", v)
				}
			} else if v.Status != Invalid || !hasReason(v, TesterProofInvalid) || v.TesterBound {
				t.Fatalf("accepted a proof made for something else: %+v", v)
			}
		})
	}
	unnamed := prove(nonce, "", digest, allowedTarget)
	if v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, &unnamed); v.Status != Invalid || v.TesterBound {
		t.Errorf("accepted a proof that names no verifier: %+v", v)
	}
}

func TestURLExclusionsCoverPathAliases(t *testing.T) {
	exclusion := grant.Exclusion{Type: grant.URL, Scheme: "https", Host: "ok.example.test", PathPrefix: "/admin"}
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Exclusions = []grant.Exclusion{exclusion}
	})
	for _, path := range []string{"/Admin", "/admin.", "/Admin%20/child", "/%61DMIN..//child", "/public/../admin", "/public/%2e%2e/ADMIN./child", "/./admin"} {
		t.Run(path, func(t *testing.T) {
			v := VerifyBytes(t.Context(), f.wire, "https://ok.example.test"+path, fixtureTime, f.policy, nil)
			if v.Status != TargetNotInScope || !hasReason(v, TargetExcluded) {
				t.Fatalf("alias was not excluded: %+v", v)
			}
		})
	}
	// The signer fenced off a path of an application, which another scheme or
	// port of the host may serve as well.
	for _, tc := range []struct {
		target string
		status Status
		reason Reason
	}{
		{"https://ok.example.test/administrator", Valid, ""},
		{"https://ok.example.test:8080/Admin.", TargetPartiallyExcluded, TargetPartialExclusion},
		{"http://ok.example.test/admin/users", TargetPartiallyExcluded, TargetPartialExclusion},
		{"http://ok.example.test/administrator", Valid, ""},
		{"https://ok.example.test/", Valid, ExclusionBelowTarget},
		{"http://ok.example.test", Valid, ExclusionBelowTarget},
	} {
		v := VerifyBytes(t.Context(), f.wire, tc.target, fixtureTime, f.policy, nil)
		if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) {
			t.Errorf("%s: got %s %v, want %s %s", tc.target, v.Status, v.Reasons, tc.status, tc.reason)
		}
		if named := slices.Equal(v.ExcludedSelectors, []grant.Exclusion{exclusion}); named != (tc.reason != "") {
			t.Errorf("%s: verdict names the exclusions %+v", tc.target, v.ExcludedSelectors)
		}
	}
}

func TestTargetBreadthAtIssueAndVerification(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, 25*time.Minute)
	for _, tc := range []struct {
		selector grant.Selector
		covered  string // a query that the selector would cover; empty when it does not decode
	}{
		{grant.Selector{Type: grant.Domain, Domain: "*.com"}, "example.com"},
		{grant.Selector{Type: grant.Domain, Domain: "*.co.uk"}, "example.co.uk"},
		{grant.Selector{Type: grant.Domain, Domain: "co.uk"}, "co.uk"},
		{grant.Selector{Type: grant.CIDR, CIDR: "0.0.0.0/0"}, ""},
		{grant.Selector{Type: grant.CIDR, CIDR: "::/0"}, ""},
		{grant.Selector{Type: grant.CIDR, CIDR: "10.0.0.0/15"}, ""},
		{grant.Selector{Type: grant.CIDR, CIDR: "2001:db8::/47"}, ""},
	} {
		t.Run(tc.selector.Domain+tc.selector.CIDR, func(t *testing.T) {
			targets := []grant.Target{{Selector: tc.selector, Basis: grant.Asserted}}
			g := f.bundle.Grant
			g.Targets = targets
			if _, err := grant.New(g, fixtureTime); err == nil {
				t.Error("issuance accepted a target beyond the breadth limit")
			}
			if tc.covered != "" {
				// What counts as a registrable domain changes with the build, so
				// a signed grant stays readable and the wide target matches nothing.
				wide := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) { g.Targets = targets })
				v := VerifyBytes(t.Context(), wide.wire, tc.covered, fixtureTime, wide.policy, nil)
				if v.Status != TargetNotInScope || !hasReason(v, TargetUnmatched) {
					t.Fatalf("a target wider than a registrable domain matched: %+v", v)
				}
				return
			}
			original, err := f.bundle.Grant.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			changed, err := canon.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			wire := bytes.Replace(f.wire, original, changed, 1)
			v := VerifyBytes(t.Context(), wire, allowedTarget, fixtureTime, f.policy, nil)
			if v.Status != Invalid || !hasReason(v, SchemaInvalid) {
				t.Fatalf("verification did not reject the selector at validation: %+v", v)
			}
		})
	}
	for _, cidr := range []string{"10.0.0.0/16", "2001:db8::/48"} {
		g := f.bundle.Grant
		g.Targets = []grant.Target{{Selector: grant.Selector{Type: grant.CIDR, CIDR: cidr}, Basis: grant.Asserted}}
		if _, err := grant.New(g, fixtureTime); err != nil {
			t.Errorf("rejected CIDR at limit %s: %v", cidr, err)
		}
	}
}

func TestAssertedTargetsWarn(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Targets = append(g.Targets,
			grant.Target{Selector: grant.Selector{Type: grant.Domain, Domain: "outside.example"}, Basis: grant.Asserted},
			grant.Target{Selector: grant.Selector{Type: grant.Domain, Domain: "ok.example.test"}, Basis: grant.Asserted},
			grant.Target{Selector: grant.Selector{Type: grant.URL, Scheme: "https", Host: "10.0.0.7", PathPrefix: "/"}, Basis: grant.Asserted},
		)
	})
	f.policy.RequireStrongSigners = true
	for _, target := range []string{"https://outside.example/login", "192.0.2.5", allowedTarget, "https://10.0.0.7/"} {
		v := VerifyBytes(t.Context(), f.wire, target, fixtureTime, f.policy, nil)
		if v.Status != ValidWithWarnings || !hasReason(v, TargetBasisAsserted) {
			t.Errorf("%s: asserted scope did not warn: %+v", target, v)
		}
	}
}

func TestRetiredSignerWarnsEvenWhenStrong(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, 25*time.Minute)
	f.policy.RequireStrongSigners = true
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, KeyRevokedAfterIssuance) {
		t.Fatalf("retired admin key did not warn: %+v", v)
	}
}

type testRevocations struct {
	at  time.Time
	err error
}

func (l testRevocations) GrantRevokedAt(context.Context, string, canon.Digest) (time.Time, error) {
	return l.at, l.err
}

func (l testRevocations) KeyRevokedAt(context.Context, string, string) (time.Time, error) {
	return time.Time{}, l.err
}

func TestUnsignedStatusDoesNotRenewBundle(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	f.policy.RevocationStatus = nil
	f.policy.Revocations, f.policy.KeyRevocations = testRevocations{}, testRevocations{}
	for _, tc := range []struct {
		at   time.Time
		want Status
	}{{fixtureTime, ValidWithWarnings}, {fixtureTime.Add(25 * time.Hour), Unverifiable}} {
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, tc.at, f.policy, nil)
		if v.Status != tc.want || !hasReason(v, RevocationUnverified) {
			t.Errorf("unsigned status at %v: got %+v, want %s with revocation_unverified", tc.at, v, tc.want)
		}
	}
}

func TestKeyRevocationAndMemberAssurance(t *testing.T) {
	for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		f := makeFixture(t, tlog.IDPMember, offset)
		v := VerifyBytes(context.Background(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
		if offset <= 0 {
			if v.Status != Invalid || !hasReason(v, KeyRevokedAtIssuance) {
				t.Fatalf("offset %v: %+v", offset, v)
			}
			continue
		}
		if v.Status != ValidWithWarnings || !hasReason(v, SignerMemberAssurance) ||
			len(v.Signers) != 1 || v.Signers[0].RevokedAt.IsZero() {
			t.Fatalf("unexpected member verdict: %+v", v)
		}
		f.policy.RequireStrongSigners = true
		v = VerifyBytes(context.Background(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
		if v.Status != Invalid || !hasReason(v, SignerAssuranceInsufficient) {
			t.Fatalf("unexpected strong assurance verdict: %+v", v)
		}
	}
}

// withSecondSigner returns the log and bundle of the fixture with a member's key
// "signer-2" that signed too. The policy asks that log about revocations.
func withSecondSigner(t *testing.T, f *fixture, second ed25519.PrivateKey) (madeLog, bundle.Bundle) {
	t.Helper()
	log := f.log.with()
	key, issue := log.entries[1], log.entries[2]
	key.KeyID, key.PublicKey, key.Assurance = "signer-2", second[32:], tlog.IDPMember
	issue.SignerKeyIDs = []string{"signer-1", "signer-2"}
	log.entries = []tlog.Entry{log.entries[0], log.entries[1], key, issue}
	log.keys, log.issue = []int{1, 2}, 3
	signature, err := sig.Sign("signer-2", second, sig.PurposeGrant, issue.GrantDigest)
	if err != nil {
		t.Fatal(err)
	}
	f.bundle.Signatures = append(slices.Clone(f.bundle.Signatures), signature)
	f.policy.RevocationStatus = log.status(t, fixtureTime)
	return log, log.build(t, *f)
}

// Whatever holds for the first signer has to hold for the others, or one signer
// could pass for two.
func TestEverySignerIsChecked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seed   byte
		change func(*bundle.Bundle)
		log    func(*madeLog)
		status Status
		reason Reason
	}{
		{name: "two signers", seed: 6, status: ValidWithWarnings, reason: SignerMemberAssurance},
		{name: "broken second signature", seed: 6, change: func(b *bundle.Bundle) {
			b.Signatures[1].Signature[0] ^= 1
		}, status: Invalid, reason: SignatureInvalid},
		{name: "one key under two key IDs", seed: 2, status: Invalid, reason: LogBindingInvalid},
		{name: "second key added after issuance", seed: 6, log: func(l *madeLog) {
			l.entries[2].AddedAt = l.entries[3].IssuedAt.Add(time.Nanosecond)
		}, status: Invalid, reason: KeyNotYetEnrolled},
	} {
		f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
		log, b := withSecondSigner(t, &f, seededKey(tc.seed))
		if tc.log != nil {
			tc.log(&log)
			b = log.build(t, f)
		}
		if tc.change != nil {
			tc.change(&b)
		}
		f.policy.MinimumSigners = 2
		v := Verify(t.Context(), b, allowedTarget, fixtureTime, f.policy, nil)
		if v.Status != tc.status || !hasReason(v, tc.reason) {
			t.Errorf("%s: got %s %v, want %s %s", tc.name, v.Status, v.Reasons, tc.status, tc.reason)
		}
	}
}

// A second signature may not make a grant weaker than the first one alone.
func TestMemberSignatureBesideAdministrator(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	_, b := withSecondSigner(t, &f, seededKey(6))
	for _, tc := range []struct {
		minimum int
		strong  bool
		status  Status
		reason  Reason
	}{
		{1, false, Valid, ""},
		{1, true, Valid, ""},
		{2, false, ValidWithWarnings, SignerMemberAssurance},
		{2, true, Invalid, SignerAssuranceInsufficient},
	} {
		policy := f.policy
		policy.MinimumSigners, policy.RequireStrongSigners = tc.minimum, tc.strong
		v := Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
		if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) || len(v.Signers) != 2 ||
			hasReason(v, SignerMemberAssurance) != (tc.reason == SignerMemberAssurance) {
			t.Errorf("minimum %d, strong %t: got %s %v, want %s %s", tc.minimum, tc.strong, v.Status, v.Reasons, tc.status, tc.reason)
		}
	}
}

// A grant signed for one log must not live on in another, where a revocation
// would never arrive.
func TestGrantNamesItsLog(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) { g.LogOrigin = "other.example.test/scopex" })
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Invalid || !hasReason(v, LogOriginMismatch) || v.Untrusted != nil {
		t.Fatalf("accepted a grant made for another log: %+v", v)
	}
}

func TestSignatureForAnotherPurpose(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	digest := f.bundle.Issue.Entry.GrantDigest
	bare := f.bundle.Signatures[0]
	bare.Signature = ed25519.Sign(f.signer, digest[:])
	for name, signature := range map[string]sig.Envelope{
		"revocation":  f.sign(t, sig.PurposeRevocation, digest),
		"bare digest": bare,
	} {
		b := f.bundle
		b.Signatures = []sig.Envelope{signature}
		v := Verify(t.Context(), b, allowedTarget, fixtureTime, f.policy, nil)
		if v.Status != Invalid || !hasReason(v, SignatureInvalid) {
			t.Errorf("%s signature passed as a grant signature: %+v", name, v)
		}
	}
}

type fakeWitnesses struct {
	at           time.Time
	err          error
	checkpoint   []byte
	cosignatures [][]byte
}

func (w *fakeWitnesses) VerifyWitnesses(checkpoint []byte, cosignatures [][]byte) (time.Time, error) {
	w.checkpoint, w.cosignatures = checkpoint, cosignatures
	return w.at, w.err
}

func TestWitnessPolicy(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	if v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil); v.Status != Valid || !hasReason(v, WitnessUnchecked) {
		t.Fatalf("missing witness policy was not reported: %+v", v)
	}
	for _, tc := range []struct {
		name      string
		witnesses fakeWitnesses
		maxAge    time.Duration
		status    Status
		reason    Reason
	}{
		{"quorum", fakeWitnesses{at: fixtureTime.Add(-time.Hour)}, 0, Valid, ""},
		{"quorum within the age limit", fakeWitnesses{at: fixtureTime.Add(-time.Hour)}, time.Hour, Valid, ""},
		{"quorum too old", fakeWitnesses{at: fixtureTime.Add(-time.Hour - time.Second)}, time.Hour, Unverifiable, WitnessQuorumUnmet},
		{"quorum from the future", fakeWitnesses{at: fixtureTime.Add(time.Hour)}, time.Hour, Unverifiable, WitnessQuorumUnmet},
		{"no quorum", fakeWitnesses{at: fixtureTime, err: errors.New("quorum not met")}, 0, Unverifiable, WitnessQuorumUnmet},
		{"quorum of nobody", fakeWitnesses{}, 0, Unverifiable, WitnessQuorumUnmet},
		{"negative age limit", fakeWitnesses{at: fixtureTime}, -1, Unverifiable, PolicyInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.Witnesses, policy.MaxWitnessAge = &tc.witnesses, tc.maxAge
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
			if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) || hasReason(v, WitnessUnchecked) {
				t.Fatalf("got %s %v, want %s %s", v.Status, v.Reasons, tc.status, tc.reason)
			}
			if tc.reason != PolicyInvalid && (string(tc.witnesses.checkpoint) != f.bundle.Checkpoint ||
				!slices.EqualFunc(tc.witnesses.cosignatures, f.bundle.Cosignatures, bytes.Equal)) {
				t.Fatal("the witnesses were not asked about the checkpoint of the bundle")
			}
		})
	}
}

func TestPasskeyBundle(t *testing.T) {
	policy := func(rpID, origin string) sig.WebAuthnPolicy {
		p := sig.WebAuthnPolicy{RPID: rpID}
		if origin != "" {
			p.Origins = []string{origin}
		}
		return p
	}
	required := policy(passkeyRPID, passkeyOrigin)
	required.RequireUserVerification = true
	verified, present := passkeyFixture(t, userPresent|userVerified), passkeyFixture(t, userPresent)
	for _, tc := range []struct {
		name   string
		f      fixture
		policy sig.WebAuthnPolicy
		status Status
		reason Reason
	}{
		{"configured", verified, policy(passkeyRPID, passkeyOrigin), Valid, ""},
		{"user verification required", verified, required, Valid, ""},
		{"user verification missing", present, required, Invalid, SignatureInvalid},
		{"other RP ID", verified, policy("other.test", passkeyOrigin), Invalid, SignatureInvalid},
		{"other origin", verified, policy(passkeyRPID, "https://other.test"), Invalid, SignatureInvalid},
		{"no RP ID", verified, policy("", passkeyOrigin), Unverifiable, PolicyInvalid},
		{"no origins", verified, policy(passkeyRPID, ""), Unverifiable, PolicyInvalid},
	} {
		tc.f.policy.WebAuthn = tc.policy
		v := VerifyBytes(t.Context(), tc.f.wire, allowedTarget, fixtureTime, tc.f.policy, nil)
		if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) {
			t.Errorf("%s: got %s %v, want %s %s", tc.name, v.Status, v.Reasons, tc.status, tc.reason)
		}
	}
}

func FuzzBundleDecodeAndVerify(f *testing.F) {
	_, public := logKeys(f)
	policy := Policy{LogOrigin: fixtureOrigin, LogVerifierKey: public}
	for _, name := range []string{"v1/bundle.json", "bundle.json"} {
		f.Add(readGolden(f, name), allowedTarget)
	}
	f.Add([]byte(`{"v":1}`), "")
	f.Add([]byte{}, "http://[::1]/")
	f.Fuzz(func(t *testing.T, wire []byte, target string) {
		v := VerifyBytes(context.Background(), wire, target, fixtureTime, policy, nil)
		if v.V != VerdictVersion || v.Status == "" {
			t.Fatal("verification returned an incomplete verdict")
		}
		if b, err := bundle.Decode(wire); err == nil {
			if typed := Verify(context.Background(), b, target, fixtureTime, policy, nil); typed.Status != v.Status {
				t.Fatalf("typed and wire verification differ: %s and %s", typed.Status, v.Status)
			}
		}
	})
}

// Anybody can send a bundle. An array with far more elements than any valid one
// must be refused before each element becomes a large struct.
func TestOversizedArraysAreNotBuilt(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	for _, field := range []string{"keys", "signatures", "targets", "exclusions"} {
		start := []byte(`"` + field + `":[`)
		wire := bytes.Replace(f.wire, start, append(start, bytes.Repeat([]byte("{},"), 60_000)...), 1)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		v := VerifyBytes(t.Context(), wire, allowedTarget, fixtureTime, f.policy, nil)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; v.Status != Invalid || allocated > 4<<20 {
			t.Errorf("%s: %s after allocating %d KiB for %d KiB", field, v.Status, allocated>>10, len(wire)>>10)
		}
	}
}
