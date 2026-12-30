package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func goldenPath(name string) string {
	return filepath.Join("..", "..", "testdata", "golden", filepath.FromSlash(name))
}

func readGolden(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(goldenPath(name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// everyField uses each target type and each optional member of a grant.
func everyField(g *grant.Grant) {
	g.Targets = []grant.Target{
		{Selector: grant.Selector{Type: grant.Domain, Domain: "*.example.test"}, Basis: grant.OrgDomain},
		{Selector: grant.Selector{Type: grant.URL, Scheme: "http", Host: "app.example.test", Port: 8080, PathPrefix: "/api"}, Basis: grant.OrgDomain},
		{Selector: grant.Selector{Type: grant.CIDR, CIDR: "2001:db8::/48"}, Basis: grant.Asserted},
		{Selector: grant.Selector{Type: grant.CloudAccount, Provider: "aws", AccountID: "123456789012"}, Basis: grant.Asserted},
		{Selector: grant.Selector{Type: grant.App, Store: "ios", BundleID: "test.example.app"}, Basis: grant.Asserted},
	}
	g.Exclusions = []grant.Exclusion{
		{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/api/admin"},
		{Type: grant.CIDR, CIDR: "2001:db8:0:1::/64"},
	}
	g.Activities = grant.Activities()
	g.Constraints = grant.Constraints{
		Flags:         []grant.ConstraintFlag{grant.NoDoS, grant.NoDataExfil, grant.BusinessHoursOnly},
		BusinessHours: &grant.BusinessHours{Timezone: "Europe/London", Start: "09:00", End: "17:30"},
	}
}

func TestGoldenWire(t *testing.T) {
	encode := func(value any) []byte {
		t.Helper()
		data, err := canon.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	grantBytes := func(f fixture) []byte {
		t.Helper()
		data, err := f.bundle.Grant.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	valid := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	valid.policy.Activity = grant.Recon
	revoked := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, true)
	retired := makeFixtureWithRevocations(t, tlog.IDPAdmin, 25*time.Minute, true)
	offline := retired.policy
	offline.RevocationStatus = nil
	every := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, everyField)
	passkey := passkeyFixture(t, userPresent|userVerified)
	status, err := revoked.policy.RevocationStatus.LookupRevocations(t.Context(), revoked.query())
	if err != nil {
		t.Fatal(err)
	}
	vectors := map[string][]byte{
		"grant.json":               grantBytes(revoked),
		"grant-every-field.json":   grantBytes(every),
		"bundle.json":              revoked.wire,
		"bundle-passkey.json":      passkey.wire,
		"revocation-query.json":    encode(revoked.query()),
		"revocation-status.json":   encode(status),
		"verdict.json":             encode(VerifyBytes(t.Context(), valid.wire, allowedTarget, fixtureTime, valid.policy, nil)),
		"verdict-key-revoked.json": encode(VerifyBytes(t.Context(), retired.wire, allowedTarget, fixtureTime, offline, nil)),
		"verdict-revoked.json":     encode(VerifyBytes(t.Context(), revoked.wire, allowedTarget, fixtureTime, revoked.policy, nil)),
	}
	for _, entry := range retired.log.entries {
		vectors[strings.ReplaceAll(string(entry.Type), ".", "-")+".json"] = encode(entry)
	}
	if len(vectors) != 14 {
		t.Fatalf("expected 14 wire fixtures, got %d", len(vectors))
	}
	for name, data := range vectors {
		if os.Getenv("SCOPEX_UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(goldenPath(name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(goldenPath(name))
		if err != nil || !bytes.Equal(want, data) {
			t.Errorf("%s changed, read error %v", name, err)
		}
	}

	// The strict decoders must accept what was just pinned.
	for name, decode := range map[string]func([]byte) error{
		"grant.json":             func(b []byte) error { _, err := grant.Decode(b); return err },
		"grant-every-field.json": func(b []byte) error { _, err := grant.Decode(b); return err },
		"bundle.json":            func(b []byte) error { _, err := bundle.Decode(b); return err },
		"bundle-passkey.json":    func(b []byte) error { _, err := bundle.Decode(b); return err },
		"revocation-query.json":  func(b []byte) error { _, err := DecodeRevocationQuery(b); return err },
		"revocation-status.json": func(b []byte) error { _, err := DecodeRevocationStatus(b); return err },
	} {
		if err := decode(vectors[name]); err != nil {
			t.Errorf("%s does not decode: %v", name, err)
		}
	}
}

// Grants and bundles handed out before version 2 have to keep verifying, and
// their revocations have to keep counting. These files never change.
func TestVersionOneStaysReadable(t *testing.T) {
	log := madeLog{org: 0, keys: []int{1}, issue: 2, at: fixtureTime}
	for _, name := range []string{"org-register", "key-add", "grant-issue", "grant-revoke", "key-revoke"} {
		entry, err := tlog.DecodeEntry(readGolden(t, "v1/"+name+".json"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name != "key-revoke" { // The key was retired in another log.
			log.entries = append(log.entries, entry)
		}
	}
	g, err := grant.Decode(readGolden(t, "v1/grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := g.Digest()
	if err != nil || g.V != grant.LegacyVersion || digest != log.entries[2].GrantDigest {
		t.Fatalf("version %d, digest matches the log: %t, error %v", g.V, digest == log.entries[2].GrantDigest, err)
	}
	if g.CheckIssuable() == nil {
		t.Error("a version 1 grant can still be issued")
	}

	_, public := logKeys(t)
	policy := Policy{LogOrigin: fixtureOrigin, LogVerifierKey: public, Activity: grant.Recon}
	wire := readGolden(t, "v1/bundle.json")
	v := VerifyBytes(t.Context(), wire, allowedTarget, fixtureTime, policy, nil)
	want := []Reason{WitnessUnchecked, IdentityEvidenceUnverified, IdentityOperatorAttestedReason, RevocationUnchecked, TesterUnbound}
	if v.Status != ValidWithWarnings || !slices.Equal(v.Reasons, want) {
		t.Fatalf("version 1 bundle without a revocation source: %s %v, want %v", v.Status, v.Reasons, want)
	}
	policy.RevocationStatus = log.status(t, fixtureTime)
	v = VerifyBytes(t.Context(), wire, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Revoked || hasReason(v, RevocationUnverified) || hasReason(v, RevocationSignatureUnverified) {
		t.Fatalf("version 1 revocation: %s %v", v.Status, v.Reasons)
	}
}
