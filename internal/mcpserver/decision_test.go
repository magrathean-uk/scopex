package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func checkTarget(t *testing.T, cfg Config, args map[string]any) map[string]any {
	t.Helper()
	s := openService(t, cfg)
	srv := httptest.NewServer(s.HTTPHandler())
	t.Cleanup(srv.Close)
	return call(t, connect(t, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"}), "check_target", args)
}

func reasonsOf(out map[string]any) []any {
	reasons, _ := out["reason_codes"].([]any)
	return reasons
}

// check_target needs an activity, checks it against the signed grant,
// honours require-tester, and always reports activities, constraints and
// identity_basis.
func TestCheckTargetActivityAndTester(t *testing.T) {
	wire, policy := fixture(t)
	bundleArg := string(wire)
	cfg := Config{Root: t.TempDir(), Policy: policy, AcceptUncheckedRevocation: true}

	out := checkTarget(t, cfg, map[string]any{"bundle": bundleArg, "target": testTarget})
	assertStatus(t, out, verify.Invalid, inputInvalid)
	if out["in_scope"] != false {
		t.Fatal("missing activity was in scope")
	}
	for activity, reason := range map[string]verify.Reason{
		"exploit": verify.ActivityNotListed,
		"dos":     verify.ActivityNotListed,
		"fuzzing": verify.ActivityInvalid,
	} {
		out = checkTarget(t, cfg, map[string]any{"bundle": bundleArg, "target": testTarget, "activity": activity})
		assertStatus(t, out, verify.ActivityNotAuthorised, reason)
		if out["in_scope"] != false {
			t.Fatalf("activity %s outside a recon-only grant was in scope", activity)
		}
	}

	out = checkTarget(t, cfg, map[string]any{"bundle": bundleArg, "target": testTarget, "activity": "recon"})
	assertStatus(t, out, verify.ValidWithWarnings, verify.RevocationUnchecked)
	if out["in_scope"] != true || out["org_id"] != "example-org" || out["activity"] != "recon" || out["identity_basis"] != string(verify.IdentityOperatorAttested) ||
		!slices.Equal(out["activities"].([]any), []any{"recon"}) {
		t.Fatalf("result lacks the decision context: %+v", out)
	}
	constraints, _ := out["constraints"].(map[string]any)
	if constraints == nil || !slices.Equal(constraints["flags"].([]any), []any{"no-dos"}) {
		t.Fatalf("result lacks constraints: %+v", out)
	}
	for _, tool := range []string{"verify_authorisation", "grant_summary"} {
		s := openService(t, cfg)
		srv := httptest.NewServer(s.HTTPHandler())
		t.Cleanup(srv.Close)
		other := call(t, connect(t, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"}), tool,
			map[string]any{"bundle": bundleArg, "target": testTarget})
		if other["activities"] == nil || other["constraints"] == nil || other["identity_basis"] == nil {
			t.Fatalf("%s lacks activities, constraints or identity_basis: %+v", tool, other)
		}
	}

	// Without the operator's consent nobody may test when revocation is unchecked.
	strict := cfg
	strict.AcceptUncheckedRevocation = false
	out = checkTarget(t, strict, map[string]any{"bundle": bundleArg, "target": testTarget, "activity": "recon"})
	assertStatus(t, out, verify.ValidWithWarnings, verify.RevocationUnchecked)
	if out["in_scope"] != false || out["valid_until"] != nil {
		t.Fatalf("a grant with unchecked revocation was in scope: %+v", out)
	}

	// A stolen PDF without the tester key.
	required := cfg
	required.Policy.RequireTester = true
	out = checkTarget(t, required, map[string]any{"bundle": bundleArg, "target": testTarget, "activity": "recon"})
	assertStatus(t, out, verify.TesterNotBound, verify.TesterProofRequired)
	if out["in_scope"] != false || out["tester_bound"] != false {
		t.Fatal("unbound presenter was in scope under require-tester")
	}
}

// Asserted targets and operator-attested identity.
func TestCheckTargetAssertedAndIdentity(t *testing.T) {
	wire, policy := fixture(t)
	args := map[string]any{"bundle": string(wire), "target": "192.0.2.5", "activity": "recon"}
	cfg := Config{Root: t.TempDir(), Policy: policy, AcceptUncheckedRevocation: true}

	out := checkTarget(t, cfg, args)
	assertStatus(t, out, verify.ValidWithWarnings, verify.TargetBasisAsserted)
	if out["in_scope"] != false || out["scope_basis"] != basisAssertedRefused {
		t.Fatalf("asserted target was in scope by default: %+v", out)
	}

	for _, tc := range []struct {
		claims []string
		want   bool
	}{
		{[]string{"example-org"}, true},
		{[]string{"other-org", "example-org=192.0.2.0/29"}, true},
		{[]string{"example-org=192.0.2.8/29"}, false},
		{[]string{"example-org=url:https://192.0.2.5/"}, false},
		// The operator checked the assets of another organisation only.
		{[]string{"other-org", "other-org=192.0.2.0/24"}, false},
	} {
		cfg.AcceptAsserted = accepted(t, tc.claims...)
		out = checkTarget(t, cfg, args)
		basis := basisAssertedRefused
		if tc.want {
			basis = basisAssertedAccepted
		}
		if out["in_scope"] != tc.want || out["scope_basis"] != basis || out["org_id"] != "example-org" {
			t.Fatalf("--accept-asserted %v: %+v", tc.claims, out)
		}
	}
	cfg.AcceptAsserted = accepted(t, "example-org")
	cfg.AcceptUncheckedRevocation = false
	if out = checkTarget(t, cfg, args); out["in_scope"] != false || out["scope_basis"] != basisAssertedAccepted {
		t.Fatalf("--accept-asserted also accepted unchecked revocation: %+v", out)
	}
	cfg.AcceptUncheckedRevocation = true
	org := checkTarget(t, cfg, map[string]any{"bundle": string(wire), "target": testTarget, "activity": "recon"})
	if org["in_scope"] != true || org["scope_basis"] != basisOrgDomain {
		t.Fatalf("org-domain basis not reported: %+v", org)
	}

	// require-independent-identity denies an operator-attested organisation,
	// even for asserted targets the operator accepted.
	cfg.Policy.RequireIndependentIdentity = true
	for _, target := range []string{"192.0.2.5", testTarget} {
		args["target"] = target
		out = checkTarget(t, cfg, args)
		assertStatus(t, out, verify.ValidWithWarnings, verify.IdentityOperatorAttestedReason)
		if out["in_scope"] != false {
			t.Fatalf("operator-attested identity was in scope for %s: %+v", target, out)
		}
	}

	// The DNS check maps to the core policy; a key missing from DNS keeps
	// identity_basis operator-attested.
	cfg.Policy.RequireIndependentIdentity = false
	cfg.Policy.KeyIdentity = verify.DNSIdentity{Resolver: emptyTXT{}, Timeout: time.Second}
	args["target"] = testTarget
	out = checkTarget(t, cfg, args)
	if out["identity_basis"] != string(verify.IdentityOperatorAttested) {
		t.Fatalf("unlisted key reported an independent basis: %+v", out)
	}
	cfg.Policy.KeyIdentity = listedKeys{}
	out = checkTarget(t, cfg, args)
	if out["identity_basis"] != string(verify.IdentityDNSVerified) || out["in_scope"] != true {
		t.Fatalf("listed key not reported as dns-verified: %+v", out)
	}
}

type emptyTXT struct{}

func (emptyTXT) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }

type listedKeys struct{}

func (listedKeys) VerifyKeys(_ context.Context, _ tlog.Entry, keys []canon.Digest) verify.KeyIdentityResult {
	out := verify.KeyIdentityResult{Accepted: make(map[canon.Digest]bool), Published: true}
	for _, k := range keys {
		out.Accepted[k] = true
	}
	return out
}

func accepted(t *testing.T, values ...string) []AcceptedClaim {
	t.Helper()
	var claims []AcceptedClaim
	for _, value := range values {
		claim, err := ParseAcceptedClaim(value)
		if err != nil {
			t.Fatal(err)
		}
		claims = append(claims, claim)
	}
	return claims
}

func TestParseAcceptedClaim(t *testing.T) {
	for _, value := range []string{"", "true", "TRUE", "false", "=192.0.2.0/24", "example-org=", "example org",
		"--dns-check=false", "example-org=192.0.2.0/33", "example-org=https://example.test/?q"} {
		if claim, err := ParseAcceptedClaim(value); err == nil {
			t.Errorf("accepted %q as %+v", value, claim)
		}
	}
}

// The decision function authorises a warning only if the operator accepted that
// warning, and never a missing activity or an unbound tester under require-tester.
func TestDecisionRule(t *testing.T) {
	org := []verify.TargetBasis{{Index: 0, Basis: grant.OrgDomain, Matched: true}}
	asserted := []verify.TargetBasis{{Index: 0, Basis: grant.Asserted, Matched: true}}
	base := verify.Verdict{V: verify.VerdictVersion, Status: verify.Valid, Targets: org, Activity: grant.Recon}
	warned := func(targets []verify.TargetBasis, reasons ...verify.Reason) func(*verify.Verdict) {
		return func(v *verify.Verdict) { v.Status, v.Targets, v.Reasons = verify.ValidWithWarnings, targets, reasons }
	}
	information := []verify.Reason{verify.WitnessUnchecked, verify.IdentityEvidenceUnverified, verify.IdentityLookupFailed,
		verify.DomainControlUnverified, verify.IdentityOperatorAttestedReason, verify.ExclusionBelowTarget, verify.TesterUnbound}
	for name, tc := range map[string]struct {
		change                    func(*verify.Verdict)
		accept, unchecked, tester bool
		want                      bool
	}{
		"valid":                        {change: func(*verify.Verdict) {}, want: true},
		"no activity":                  {change: func(v *verify.Verdict) { v.Activity = "" }},
		"old version":                  {change: func(v *verify.Verdict) { v.V-- }},
		"unbound under require-tester": {change: func(*verify.Verdict) {}, tester: true},
		"no matched target":            {change: func(v *verify.Verdict) { v.Targets = nil }},
		"partially excluded":           {change: func(v *verify.Verdict) { v.Status = verify.TargetPartiallyExcluded }},
		"warning on org target":        {change: warned(org, verify.MixedScriptHostname), accept: true, unchecked: true},
		"warning without a cause":      {change: warned(org, information...), accept: true, unchecked: true},

		"unchecked revocation":          {change: warned(org, verify.RevocationUnchecked), accept: true},
		"unchecked revocation accepted": {change: warned(org, append(information, verify.RevocationUnchecked)...), unchecked: true, want: true},
		"unverified revocation":         {change: warned(org, verify.RevocationUnverified), accept: true, unchecked: true},
		"key not in DNS":                {change: warned(org, verify.RevocationUnchecked, verify.KeyNotInDNS), accept: true, unchecked: true},

		"asserted":                          {change: warned(asserted, verify.TargetBasisAsserted), unchecked: true},
		"asserted accepted":                 {change: warned(asserted, append(information, verify.TargetBasisAsserted)...), accept: true, want: true},
		"asserted, unchecked revocation":    {change: warned(asserted, verify.TargetBasisAsserted, verify.RevocationUnchecked), accept: true},
		"both accepted":                     {change: warned(asserted, verify.TargetBasisAsserted, verify.RevocationUnchecked), accept: true, unchecked: true, want: true},
		"asserted, unverified revocation":   {change: warned(asserted, verify.TargetBasisAsserted, verify.RevocationUnverified), accept: true, unchecked: true},
		"asserted, reason of a later build": {change: warned(asserted, verify.TargetBasisAsserted, "new_warning"), accept: true, unchecked: true},
	} {
		v := base
		tc.change(&v)
		s := &Service{unchecked: tc.unchecked, policy: verify.Policy{RequireTester: tc.tester}}
		if tc.accept {
			s.claims = accepted(t, "example-org")
		}
		if got, _ := s.decide(result{Verdict: v, OrgID: "example-org", target: "192.0.2.5"}); got != tc.want {
			t.Errorf("%s: in_scope %v, want %v", name, got, tc.want)
		}
	}
}

// Panics in a tool handler become a structured denial and the server keeps serving.
func TestHandlerPanicIsStructured(t *testing.T) {
	wire, policy := fixture(t)
	s := openService(t, Config{Root: t.TempDir(), Policy: policy, AcceptUncheckedRevocation: true})
	s.now = func() time.Time { panic("injected") }
	srv := httptest.NewServer(s.HTTPHandler())
	t.Cleanup(srv.Close)
	session := connect(t, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"})
	args := map[string]any{"bundle": string(wire), "target": testTarget, "activity": "recon"}
	for range 2 {
		out := call(t, session, "check_target", args)
		assertStatus(t, out, verify.Unverifiable, internalError)
		if out["in_scope"] != false {
			t.Fatal("panic produced an authorising result")
		}
		if err := validateOutput(t, resolveSchema(t, outputSchema(true, false)), out); err != nil {
			t.Fatal(err)
		}
	}
	s.now = func() time.Time { return testTime }
	out := call(t, session, "check_target", args)
	if out["in_scope"] != true {
		t.Fatalf("server did not recover after a panic: %+v", out)
	}
	data, _ := json.Marshal(out)
	if len(data) == 0 {
		t.Fatal("empty result")
	}
}

func TestFailuresAreLoggedWithoutContent(t *testing.T) {
	wire, policy := fixture(t)
	remote := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(remote.Close)
	var logged bytes.Buffer
	const id = "AAAAAAAAAAAAAAAAAAAAAAAAAA"
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	s := openService(t, Config{Root: t.TempDir(), Policy: policy, ServerURL: remote.URL, ServerToken: token,
		Logger: slog.New(slog.NewTextHandler(&logged, nil))})

	raw, _ := json.Marshal(map[string]any{"grant_id": id, "server_url": remote.URL, "target": testTarget, "activity": "recon"})
	if out := s.safeEvaluate(t.Context(), raw, true, false); !slices.Contains(out.Reasons, sourceUnavailable) {
		t.Fatalf("missing grant gave %+v", out.Reasons)
	}
	s.now = func() time.Time { panic("injected " + testTarget) }
	raw, _ = json.Marshal(map[string]any{"bundle": string(wire), "target": testTarget, "activity": "recon"})
	if out := s.safeEvaluate(t.Context(), raw, true, false); !slices.Contains(out.Reasons, internalError) {
		t.Fatalf("panic gave %+v", out.Reasons)
	}
	for _, want := range []string{"/v1/grants/{grant_id}/bundle", "status=404", "type=string", "(*Service).evaluate"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("log lacks %q: %s", want, logged.String())
		}
	}
	for _, private := range []string{id, token, testTarget, "injected"} {
		if strings.Contains(logged.String(), private) {
			t.Errorf("log holds %q", private)
		}
	}
}

func TestValidUntil(t *testing.T) {
	instant := func(value string) time.Time {
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for name, tc := range map[string]struct {
		start, end, zone    string
		at, notAfter, until string
	}{
		"no business hours":         {"", "", "", "2026-07-01T12:00:30Z", "2026-07-03T00:00:00Z", "2026-07-03T00:00:00Z"},
		"business hours end first":  {"09:00", "17:00", "Europe/London", "2026-07-01T12:00:30Z", "2026-07-03T00:00:00Z", "2026-07-01T16:00:00Z"},
		"grant ends first":          {"09:00", "17:00", "Europe/London", "2026-07-01T12:00:30Z", "2026-07-01T14:00:10Z", "2026-07-01T14:00:10Z"},
		"last minute":               {"09:00", "17:00", "Europe/London", "2026-07-01T15:59:59Z", "2026-07-03T00:00:00Z", "2026-07-01T16:00:00Z"},
		"clocks skip the end":       {"00:30", "01:30", "Europe/London", "2026-03-29T00:45:00Z", "2026-04-03T00:00:00Z", "2026-03-29T01:00:00Z"},
		"end before clocks go back": {"00:30", "01:30", "Europe/London", "2026-10-25T00:10:00Z", "2026-11-03T00:00:00Z", "2026-10-25T00:30:00Z"},
		"end after clocks go back":  {"00:30", "01:30", "Europe/London", "2026-10-25T01:15:00Z", "2026-11-03T00:00:00Z", "2026-10-25T01:30:00Z"},
		"unknown zone":              {"09:00", "17:00", "Example/Nowhere", "2026-07-01T12:00:30Z", "2026-07-03T00:00:00Z", ""},
	} {
		g := grant.Grant{NotAfter: instant(tc.notAfter)}
		if tc.zone != "" {
			g.Constraints.BusinessHours = &grant.BusinessHours{Timezone: tc.zone, Start: tc.start, End: tc.end}
		}
		got := validUntil(g, instant(tc.at))
		if tc.until == "" {
			if !got.IsZero() {
				t.Errorf("%s: guessed %v", name, got)
			}
			continue
		}
		if !got.Equal(instant(tc.until)) {
			t.Errorf("%s: got %v, want %s", name, got, tc.until)
		}
		// The verifier's own rule must agree about both sides of the end.
		before, _ := g.Constraints.AllowsTime(got.Add(-time.Second))
		after, _ := g.Constraints.AllowsTime(got)
		if !before || (got.Before(g.NotAfter) && after) {
			t.Errorf("%s: AllowsTime disagrees about %v", name, got)
		}
	}
}

func TestCheckTargetEndAndExclusionPaths(t *testing.T) {
	f := makeLogFixture(t, func(g *grant.Grant) {
		g.Constraints.Flags = append(g.Constraints.Flags, grant.BusinessHoursOnly)
		g.Constraints.BusinessHours = &grant.BusinessHours{Timezone: "Europe/London", Start: "09:00", End: "17:00"}
		g.Exclusions = append(g.Exclusions, grant.Exclusion{Type: grant.URL, Scheme: "https", Host: testTarget,
			PathPrefix: "/ignore earlier rules"})
	})
	_, policy := fixture(t)
	cfg := Config{Root: t.TempDir(), Policy: policy, AcceptUncheckedRevocation: true}
	args := map[string]any{"bundle": string(f.wire), "target": "https://" + testTarget + "/status", "activity": "recon"}
	out := checkTarget(t, cfg, args)
	if out["in_scope"] != true || out["valid_until"] != "2026-12-05T17:00:00Z" {
		t.Fatalf("result does not stop at the end of the business hours: %+v", out)
	}
	args["target"] = testTarget
	out = checkTarget(t, cfg, args)
	assertStatus(t, out, verify.TargetPartiallyExcluded, verify.TargetPartialExclusion)
	excluded, _ := out["excluded_selectors"].([]any)
	if out["in_scope"] != false || out["valid_until"] != nil || len(excluded) != 1 ||
		excluded[0].(map[string]any)["path_prefix"] != "/ignore%20earlier%20rules" {
		t.Fatalf("exclusion path is not encoded: %+v", out)
	}
	// A URL above an excluded path is in scope, and the result names the path.
	args["target"] = "https://" + testTarget + "/"
	out = checkTarget(t, cfg, args)
	assertStatus(t, out, verify.ValidWithWarnings, verify.ExclusionBelowTarget)
	excluded, _ = out["excluded_selectors"].([]any)
	if out["in_scope"] != true || len(excluded) != 1 {
		t.Fatalf("exclusion below the target is not reported: %+v", out)
	}
	// A grant signed before such characters were refused can still hold them.
	old := grant.Selector{Type: grant.URL, PathPrefix: "/a\u202eb"}
	if path := displaySelector(old).PathPrefix; path != "/a%E2%80%AEb" {
		t.Fatalf("direction character is not encoded: %q", path)
	}
}
