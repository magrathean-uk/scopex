package mcpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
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

// F6: check_target needs an activity, checks it against the signed grant,
// honours require-tester, and always reports activities, constraints and
// identity_basis.
func TestCheckTargetActivityAndTester(t *testing.T) {
	wire, policy := fixture(t)
	bundleArg := string(wire)
	cfg := Config{Root: t.TempDir(), Policy: policy}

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
	assertStatus(t, out, verify.Valid, "")
	if out["in_scope"] != true || out["activity"] != "recon" || out["identity_basis"] != string(verify.IdentityOperatorAttested) ||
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

	// Reviewer scenario: a stolen PDF without the tester key.
	required := cfg
	required.Policy.RequireTester = true
	out = checkTarget(t, required, map[string]any{"bundle": bundleArg, "target": testTarget, "activity": "recon"})
	assertStatus(t, out, verify.TesterNotBound, verify.TesterProofRequired)
	if out["in_scope"] != false || out["tester_bound"] != false {
		t.Fatal("unbound presenter was in scope under require-tester")
	}
}

// F5 and F2: asserted targets and operator-attested identity.
func TestCheckTargetAssertedAndIdentity(t *testing.T) {
	wire, policy := fixture(t)
	args := map[string]any{"bundle": string(wire), "target": "192.0.2.5", "activity": "recon"}
	cfg := Config{Root: t.TempDir(), Policy: policy}

	out := checkTarget(t, cfg, args)
	assertStatus(t, out, verify.ValidWithWarnings, verify.TargetBasisAsserted)
	if out["in_scope"] != false || out["scope_basis"] != basisAssertedRefused {
		t.Fatalf("asserted target was in scope by default: %+v", out)
	}

	cfg.AcceptAsserted = true
	out = checkTarget(t, cfg, args)
	if out["in_scope"] != true || out["scope_basis"] != basisAssertedAccepted {
		t.Fatalf("--accept-asserted did not apply: %+v", out)
	}
	org := checkTarget(t, cfg, map[string]any{"bundle": string(wire), "target": testTarget, "activity": "recon"})
	if org["in_scope"] != true || org["scope_basis"] != basisOrgDomain {
		t.Fatalf("org-domain basis not reported: %+v", org)
	}

	// F2: require-independent-identity denies an operator-attested organisation,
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

	// F2: the DNS check maps to the core policy; a key missing from DNS keeps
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

func (listedKeys) VerifyKeys(_ context.Context, _ tlog.Entry, keys []canon.Digest) map[canon.Digest]bool {
	out := make(map[canon.Digest]bool)
	for _, k := range keys {
		out[k] = true
	}
	return out
}

// The decision function never authorises a warning other than an accepted
// asserted basis, a missing activity, or an unbound tester under require-tester.
func TestDecisionRule(t *testing.T) {
	org := []verify.TargetBasis{{Index: 0, Basis: grant.OrgDomain, Matched: true}}
	asserted := []verify.TargetBasis{{Index: 0, Basis: grant.Asserted, Matched: true}}
	base := verify.Verdict{V: verify.VerdictVersion, Status: verify.Valid, Targets: org, Activity: grant.Recon}
	for name, tc := range map[string]struct {
		v              func(verify.Verdict) verify.Verdict
		accept, tester bool
		want           bool
	}{
		"valid":                        {v: func(v verify.Verdict) verify.Verdict { return v }, want: true},
		"no activity":                  {v: func(v verify.Verdict) verify.Verdict { v.Activity = ""; return v }},
		"old version":                  {v: func(v verify.Verdict) verify.Verdict { v.V--; return v }},
		"unbound under require-tester": {v: func(v verify.Verdict) verify.Verdict { return v }, tester: true},
		"no matched target":            {v: func(v verify.Verdict) verify.Verdict { v.Targets = nil; return v }},
		"warnings on org target": {v: func(v verify.Verdict) verify.Verdict {
			v.Status, v.Reasons = verify.ValidWithWarnings, []verify.Reason{verify.MixedScriptHostname}
			return v
		}, accept: true},
		"asserted with unverified revocation": {v: func(v verify.Verdict) verify.Verdict {
			v.Status, v.Targets = verify.ValidWithWarnings, asserted
			v.Reasons = []verify.Reason{verify.TargetBasisAsserted, verify.RevocationUnverified}
			return v
		}, accept: true},
		"asserted with unknown reason": {v: func(v verify.Verdict) verify.Verdict {
			v.Status, v.Targets = verify.ValidWithWarnings, asserted
			v.Reasons = []verify.Reason{verify.TargetBasisAsserted, "new_warning"}
			return v
		}, accept: true},
		"asserted not accepted": {v: func(v verify.Verdict) verify.Verdict {
			v.Status, v.Targets, v.Reasons = verify.ValidWithWarnings, asserted, []verify.Reason{verify.TargetBasisAsserted}
			return v
		}},
		"asserted accepted": {v: func(v verify.Verdict) verify.Verdict {
			v.Status, v.Targets, v.Reasons = verify.ValidWithWarnings, asserted, []verify.Reason{verify.TargetBasisAsserted}
			return v
		}, accept: true, want: true},
		"partially excluded": {v: func(v verify.Verdict) verify.Verdict { v.Status = verify.TargetPartiallyExcluded; return v }},
	} {
		s := &Service{asserted: tc.accept, policy: verify.Policy{RequireTester: tc.tester}}
		if got, _ := s.decide(tc.v(base)); got != tc.want {
			t.Errorf("%s: in_scope %v, want %v", name, got, tc.want)
		}
	}
}

// Panics in a tool handler become a structured denial and the server keeps serving.
func TestHandlerPanicIsStructured(t *testing.T) {
	wire, policy := fixture(t)
	s := openService(t, Config{Root: t.TempDir(), Policy: policy})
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
