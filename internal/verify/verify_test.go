package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

var fixtureTime = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

const fixtureOrigin = "log.example.test/scopex"
const allowedTarget = "https://ok.example.test/api"
const noKeyRevocation = time.Duration(1<<63 - 1)

type fixture struct {
	bundle  bundle.Bundle
	wire    []byte
	entries [][]byte
	policy  Policy
	tester  ed25519.PrivateKey
	db      store.Store
	logKey  string
}

func makeFixture(t testing.TB, assurance tlog.SignerAssurance, revocationOffset time.Duration, customise ...func(*grant.Grant)) fixture {
	t.Helper()
	return makeFixtureWithRevocations(t, assurance, revocationOffset, true, customise...)
}

func makeFixtureWithRevocations(t testing.TB, assurance tlog.SignerAssurance, revocationOffset time.Duration, revokeGrant bool, customise ...func(*grant.Grant)) fixture {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "golden.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	evidence := []byte("synthetic identity evidence")
	org := tlog.Entry{Type: tlog.OrgRegister, OrgID: "example-org", Domains: []string{"example.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(evidence)}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	tester := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	key := tlog.Entry{Type: tlog.KeyAdd, OrgID: org.OrgID, KeyID: "signer-1", PublicKey: signer[32:],
		Alg: sig.Ed25519, Assurance: assurance, RoleTitle: "Security", AddedAt: fixtureTime.Add(-time.Hour)}
	g := grant.Grant{
		V: 1, GrantID: "AAAAAAAAAAAAAAAAAAAAAAAAAA", OrgID: org.OrgID, OrgDomains: org.Domains,
		Tester: grant.Tester{Name: "Fixture Tester", PublicKey: tester[32:]},
		Targets: []grant.Target{
			{Selector: grant.Selector{Type: grant.Domain, Domain: "*.example.test"}, Basis: grant.OrgDomain},
			{Selector: grant.Selector{Type: grant.CIDR, CIDR: "192.0.2.0/24"}, Basis: grant.Asserted},
		},
		Exclusions: []grant.Exclusion{{Type: grant.Domain, Domain: "excluded.example.test"}},
		NotBefore:  fixtureTime.Add(-time.Minute), NotAfter: fixtureTime.Add(7 * 24 * time.Hour),
		Activities: []grant.Activity{grant.Recon}, Constraints: grant.Constraints{Flags: []grant.ConstraintFlag{grant.NoDoS}},
		Contact: "soc@example.test", Notes: "<fixture> — free text", Salt: bytes.Repeat([]byte{0x44}, 32),
		IssuedAt: fixtureTime.Add(-30 * time.Minute),
	}
	for _, change := range customise {
		change(&g)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign(key.KeyID, signer, digest)
	if err != nil {
		t.Fatal(err)
	}
	logKey, logPub, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), fixtureOrigin)
	if err != nil {
		t.Fatal(err)
	}
	out := fixture{policy: Policy{LogOrigin: fixtureOrigin, LogVerifierKey: logPub}, tester: tester, db: db, logKey: logKey}
	if err := db.Update(ctx, func(w store.Writer) error {
		if _, err := w.RegisterOrg(org, evidence); err != nil {
			return err
		}
		if _, err := w.AddKey(key); err != nil {
			return err
		}
		if _, err := w.IssueGrant(g, []sig.Envelope{signature}, sig.WebAuthnPolicy{}); err != nil {
			return err
		}
		if revokeGrant {
			revokedAt := fixtureTime.Add(-10 * time.Minute)
			revokeDigest, err := tlog.RevocationDigest(org.OrgID, digest, revokedAt)
			if err != nil {
				return err
			}
			revocationSignature, err := sig.Sign(key.KeyID, signer, revokeDigest)
			if err != nil {
				return err
			}
			revocation := tlog.Entry{Type: tlog.GrantRevoke, OrgID: org.OrgID, GrantDigest: digest, RevokedAt: revokedAt,
				RevocationSignature: &revocationSignature}
			if _, err := w.RevokeGrant(revocation, sig.WebAuthnPolicy{}); err != nil {
				return err
			}
		}
		if revocationOffset != noKeyRevocation {
			key.Type, key.RevokedAt = tlog.KeyRevoke, g.IssuedAt.Add(revocationOffset)
			if _, err := w.RevokeKey(key); err != nil {
				return err
			}
		}
		_, signed, err := tlog.NewCheckpoint(w, fixtureOrigin, logKey, fixtureTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{
			Cosignatures:   [][]byte{[]byte("opaque witness evidence")},
			TimestampProof: []byte("opaque timestamp evidence"),
		})
	}); err != nil {
		t.Fatal(err)
	}
	out.bundle, err = bundle.Build(ctx, db, g.GrantID)
	if err != nil {
		t.Fatal(err)
	}
	out.wire, err = out.bundle.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.View(ctx, func(r store.Reader) error {
		count, err := r.LeafCount()
		if err != nil {
			return err
		}
		for index := range count {
			leaf, err := r.Leaf(index)
			if err != nil {
				return err
			}
			out.entries = append(out.entries, leaf)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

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
	policy.Revocations = testRevocations{at: fixtureTime}
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Revoked, GrantRevoked)
	require(VerifyBytes(ctx, f.wire, "excluded.example.test", fixtureTime, policy, nil), TargetNotInScope, TargetExcluded)
	policy.Revocations = testRevocations{err: errors.New("private remote error")}
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Unverifiable, RevocationLookupFailed)
	policy.Revocations = nil
	policy.MinimumSigners = 2
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), Invalid, SignerCountInsufficient)
	policy.MinimumSigners = 1
	policy.RequireTester = true
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, nil), TesterNotBound, TesterProofRequired)
	nonce, err := NewTesterNonce()
	if err != nil {
		t.Fatal(err)
	}
	proof := TesterProof{ExpectedNonce: nonce, Signature: ed25519.Sign(f.tester, TesterMessage(nonce))}
	v = VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, &proof)
	require(v, Valid, "")
	if !v.TesterBound {
		t.Fatal("tester proof failed to bind")
	}
	proof.ExpectedNonce[3] ^= 1
	require(VerifyBytes(ctx, f.wire, allowedTarget, fixtureTime, policy, &proof), Invalid, TesterProofInvalid)
	tampered := bytes.Replace(f.wire, []byte("Fixture Tester"), []byte("Untrusted Tester"), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SignatureInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"grant":{`), []byte(`"grant": { `), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"checkpoint":`), []byte(`"extra":0,"checkpoint":`), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	tampered = bytes.Replace(f.wire, []byte(`"checkpoint":`), []byte(`"checkpoint":"","checkpoint":`), 1)
	require(VerifyBytes(ctx, tampered, allowedTarget, fixtureTime, f.policy, nil), Invalid, SchemaInvalid)
	for _, leaf := range f.entries {
		for _, private := range []string{"Fixture Tester", "excluded.example.test", "192.0.2.0/24",
			"not_before", "not_after", "Private", "soc@example.test"} {
			if bytes.Contains(leaf, []byte(private)) {
				t.Errorf("private grant data appeared in a public leaf: %s", private)
			}
		}
	}
}

func TestURLExclusionsCoverPathAliases(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Exclusions = []grant.Exclusion{{Type: grant.URL, Scheme: "https", Host: "ok.example.test", PathPrefix: "/admin"}}
	})
	for _, path := range []string{"/Admin", "/admin.", "/Admin%20/child", "/%61DMIN..//child", "/public/../admin", "/public/%2e%2e/ADMIN./child", "/./admin"} {
		t.Run(path, func(t *testing.T) {
			v := VerifyBytes(t.Context(), f.wire, "https://ok.example.test"+path, fixtureTime, f.policy, nil)
			if v.Status != TargetNotInScope || !hasReason(v, TargetExcluded) {
				t.Fatalf("alias was not excluded: %+v", v)
			}
		})
	}
	for _, target := range []string{"https://ok.example.test/administrator", "https://ok.example.test:8080/Admin."} {
		v := VerifyBytes(t.Context(), f.wire, target, fixtureTime, f.policy, nil)
		if v.Status != Valid {
			t.Errorf("distinct origin or segment was excluded: %+v", v)
		}
	}
}

func TestTargetBreadthAtIssueAndVerification(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, 25*time.Minute)
	for _, selector := range []grant.Selector{
		{Type: grant.Domain, Domain: "*.com"},
		{Type: grant.Domain, Domain: "*.co.uk"},
		{Type: grant.Domain, Domain: "co.uk"},
		{Type: grant.CIDR, CIDR: "0.0.0.0/0"},
		{Type: grant.CIDR, CIDR: "::/0"},
		{Type: grant.CIDR, CIDR: "10.0.0.0/15"},
		{Type: grant.CIDR, CIDR: "2001:db8::/47"},
	} {
		t.Run(selector.Domain+selector.CIDR, func(t *testing.T) {
			g := f.bundle.Grant
			g.Targets = []grant.Target{{Selector: selector, Basis: grant.Asserted}}
			if _, err := grant.New(g, fixtureTime); err == nil {
				t.Error("issuance accepted a target beyond the breadth limit")
			}
			original, err := f.bundle.Grant.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := canon.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			wire := bytes.Replace(f.wire, original, legacy, 1)
			v := VerifyBytes(t.Context(), wire, allowedTarget, fixtureTime, f.policy, nil)
			if v.Status != Invalid || !hasReason(v, SchemaInvalid) {
				t.Fatalf("verification did not reject the legacy selector at validation: %+v", v)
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

// docs/DESIGN.md states this trust boundary: an admin key that only the operator
// vouches for is accepted, even with a DNS check, until the verifier also
// requires independent identity.
func TestUnlistedAdminKeyNeedsIndependentIdentityPolicy(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	f.policy.KeyIdentity = DNSIdentity{Resolver: &fakeTXT{}}
	for _, tc := range []struct {
		independent bool
		want        Status
	}{{false, Valid}, {true, ValidWithWarnings}} {
		f.policy.RequireIndependentIdentity = tc.independent
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
		if v.Status != tc.want || v.IdentityBasis != IdentityOperatorAttested || !hasReason(v, IdentityOperatorAttestedReason) {
			t.Errorf("require independent identity %t: got %+v, want %s", tc.independent, v, tc.want)
		}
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
	f.policy.Revocations, f.policy.KeyRevocations = testRevocations{}, testRevocations{}
	for _, tc := range []struct {
		at   time.Time
		want Status
	}{{fixtureTime, ValidWithWarnings}, {fixtureTime.Add(25 * time.Hour), Unverifiable}} {
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, tc.at, f.policy, nil)
		if v.Status != tc.want || !hasReason(v, Reason("revocation_unverified")) {
			t.Errorf("unsigned status at %v: got %+v, want %s with revocation_unverified", tc.at, v, tc.want)
		}
	}
}

func hasReason(v Verdict, reason Reason) bool {
	for _, got := range v.Reasons {
		if got == reason {
			return true
		}
	}
	return false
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

func TestGoldenWire(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	retired := makeFixture(t, tlog.IDPAdmin, 25*time.Minute)
	g, err := f.bundle.Grant.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := canon.Marshal(VerifyBytes(context.Background(), f.wire, allowedTarget, fixtureTime, f.policy, nil))
	if err != nil {
		t.Fatal(err)
	}
	vectors := map[string][]byte{"grant.json": g, "bundle.json": f.wire, "verdict.json": verdict}
	retiredVerdict, err := canon.Marshal(VerifyBytes(t.Context(), retired.wire, allowedTarget, fixtureTime, retired.policy, nil))
	if err != nil {
		t.Fatal(err)
	}
	vectors["verdict-key-revoked.json"] = retiredVerdict
	for _, leaf := range retired.entries {
		entry, err := tlog.DecodeEntry(leaf)
		if err != nil {
			t.Fatal(err)
		}
		vectors[strings.ReplaceAll(string(entry.Type), ".", "-")+".json"] = leaf
	}
	if len(vectors) != 9 {
		t.Fatalf("expected nine wire fixtures, got %d", len(vectors))
	}
	for name, data := range vectors {
		path := filepath.Join("..", "..", "testdata", "golden", name)
		if os.Getenv("SCOPEX_UPDATE_GOLDEN") == "1" {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(want, data) {
			t.Errorf("%s changed, read error %v", name, err)
		}
	}
}

func FuzzBundleDecodeAndVerify(f *testing.F) {
	wire, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "bundle.json"))
	if err != nil {
		f.Fatal(err)
	}
	log := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	public, err := note.NewEd25519VerifierKey(fixtureOrigin, log.Public().(ed25519.PublicKey))
	if err != nil {
		f.Fatal(err)
	}
	policy := Policy{LogOrigin: fixtureOrigin, LogVerifierKey: public}
	f.Add(wire, allowedTarget)
	f.Add([]byte(`{"v":1}`), "")
	f.Add([]byte{}, "http://[::1]/")
	f.Fuzz(func(t *testing.T, wire []byte, target string) {
		v := VerifyBytes(context.Background(), wire, target, fixtureTime, policy, nil)
		if v.V != VerdictVersion || v.Status == "" {
			t.Fatal("verification returned an incomplete verdict")
		}
	})
}
