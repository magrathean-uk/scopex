package grant

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFieldErrorsNameTheField(t *testing.T) {
	valid := Target{Selector: Selector{Type: Domain, Domain: "app.example.com"}}
	second := func(s Selector) func(*Grant) {
		return func(g *Grant) { g.Targets = []Target{valid, {Selector: s}} }
	}
	hours := func(zone, start, end string) func(*Grant) {
		return func(g *Grant) {
			g.Constraints = Constraints{Flags: []ConstraintFlag{BusinessHoursOnly},
				BusinessHours: &BusinessHours{Timezone: zone, Start: start, End: end}}
		}
	}
	for _, tc := range []struct {
		change func(*Grant)
		field  string
		index  int
		reason string
	}{
		{func(g *Grant) { g.V = LegacyVersion }, "v", -1, "unsupported_version"},
		{func(g *Grant) { g.LogOrigin = "" }, "log_origin", -1, "required"},
		{func(g *Grant) { g.LogOrigin = "two words" }, "log_origin", -1, "invalid_origin"},
		{func(g *Grant) { g.OrgID = "secret value" }, "org_id", -1, "invalid_identifier"},
		{func(g *Grant) { g.OrgDomains = []string{"example.com", "secret value"} }, "org_domains", 1, "invalid_domain"},
		{func(g *Grant) { g.OrgDomains = []string{"example.com", "Example.com"} }, "org_domains", 1, "duplicate"},
		{func(g *Grant) { g.Tester.Name = " " }, "tester.name", -1, "required"},
		{func(g *Grant) { g.Tester.PublicKey = nil }, "tester.public_key", -1, "invalid_length"},
		{func(g *Grant) { g.Contact = strings.Repeat("secret value", 100) }, "contact", -1, "too_long"},
		{func(g *Grant) { g.Notes = "secret value\x00" }, "notes", -1, "control_characters"},
		{func(g *Grant) { g.NotBefore = time.Time{} }, "not_before", -1, "required"},
		{func(g *Grant) { g.NotAfter = g.NotBefore }, "not_after", -1, "invalid_window"},
		{func(g *Grant) { g.NotAfter = g.NotAfter.Add(1) }, "not_after", -1, "window_too_long"},
		{func(g *Grant) { g.Targets = nil }, "targets", -1, "required"},
		{second(Selector{Type: "secret value"}), "targets", 1, "unknown_target_type"},
		{second(Selector{Type: CIDR, CIDR: "10.0.0.0/8"}), "targets", 1, "cidr_too_wide"},
		{second(Selector{Type: CIDR, CIDR: "::ffff:10.0.0.0/104"}), "targets", 1, "cidr_too_wide"},
		{second(Selector{Type: Domain, Domain: "app.example.com", CIDR: "secret value"}), "targets", 1, "wrong_fields_for_type"},
		{second(Selector{Type: URL, Scheme: "https", Host: "example.com", PathPrefix: "/%"}), "targets", 1, "invalid_path"},
		{func(g *Grant) { g.Exclusions = []Exclusion{{Type: CIDR, CIDR: "secret value"}} }, "exclusions", 0, "invalid_cidr"},
		{func(g *Grant) { g.Activities = nil }, "activities", -1, "required"},
		{func(g *Grant) { g.Activities = []Activity{Recon, "secret value"} }, "activities", 1, "unknown_activity"},
		{func(g *Grant) { g.Constraints.Flags = []ConstraintFlag{"secret value"} }, "constraints.flags", 0, "unknown_constraint"},
		{func(g *Grant) { g.Constraints.BusinessHours = &BusinessHours{} }, "constraints.business_hours", -1, "flag_missing"},
		{hours("secret value", "09:00", "17:00"), "constraints.business_hours.timezone", -1, "invalid_timezone"},
		{hours("UTC", "9:00", "17:00"), "constraints.business_hours.start", -1, "invalid_time"},
		{hours("UTC", "17:00", "09:00"), "constraints.business_hours.end", -1, "invalid_window"},
	} {
		draft := testDraft()
		tc.change(&draft)
		_, err := New(draft, testTime)
		assertFieldError(t, err, tc.field, tc.index, tc.reason)
		if err != nil && strings.Contains(err.Error(), "secret value") {
			t.Errorf("%s: the error repeats the submitted value", tc.field)
		}
	}
}

func assertFieldError(t *testing.T, err error, field string, index int, reason string) {
	t.Helper()
	got, ok := errors.AsType[*FieldError](err)
	if !ok || *got != (FieldError{Field: field, Index: index, Reason: reason}) {
		t.Errorf("error = %#v (%v), want %s[%d] %s", err, err, field, index, reason)
	}
}

// These rules may change with the build or with policy. They bind a new grant,
// while a grant that breaks them and is already signed stays readable.
func TestIssueRules(t *testing.T) {
	target := func(s Selector, basis Basis) func(*Grant) {
		return func(g *Grant) { g.Targets = []Target{{Selector: s, Basis: basis}} }
	}
	for _, tc := range []struct {
		change func(*Grant)
		field  string
		index  int
		reason string
	}{
		{target(Selector{Type: Domain, Domain: "com"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: Domain, Domain: "*.com"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: Domain, Domain: "*.co.uk"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: Domain, Domain: "*.kawasaki.jp"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: Domain, Domain: "*.compute-1.amazonaws.com"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: URL, Scheme: "https", Host: "co.uk", PathPrefix: "/"}, Asserted), "targets", 0, "domain_too_wide"},
		{target(Selector{Type: Domain, Domain: "app.example.com"}, Asserted), "targets", 0, "invalid_basis"},
		{target(Selector{Type: URL, Scheme: "https", Host: "app.example.com", PathPrefix: "/a\u200b"}, OrgDomain), "targets", 0, "disguised_text"},
		{func(g *Grant) {
			g.Exclusions = []Exclusion{{Type: URL, Scheme: "https", Host: "app.example.com", PathPrefix: "/\u202eb"}}
		}, "exclusions", 0, "disguised_text"},
		{func(g *Grant) { g.LogOrigin = "log\u200b" }, "log_origin", -1, "disguised_text"},
		{func(g *Grant) { g.Tester.Name = "\u200b" }, "tester.name", -1, "disguised_text"},
		{func(g *Grant) { g.Contact = "\u202egro.elpmaxe@cos" }, "contact", -1, "disguised_text"},
		{func(g *Grant) { g.Notes = "one\u2028two" }, "notes", -1, "disguised_text"},
		{func(g *Grant) {
			g.NotBefore, g.NotAfter = testTime.Add(MaxLead+time.Second), testTime.Add(MaxLead+time.Hour)
		}, "not_before", -1, "starts_too_late"},
		{func(g *Grant) {
			g.Constraints = Constraints{Flags: []ConstraintFlag{BusinessHoursOnly},
				BusinessHours: &BusinessHours{Timezone: "europe/london", Start: "09:00", End: "17:00"}}
		}, "constraints.business_hours.timezone", -1, "unknown_timezone"},
	} {
		draft := testDraft()
		tc.change(&draft)
		_, err := New(draft, testTime)
		assertFieldError(t, err, tc.field, tc.index, tc.reason)

		g, err := New(testDraft(), testTime)
		if err != nil {
			t.Fatal(err)
		}
		tc.change(&g)
		assertFieldError(t, g.CheckIssuable(), tc.field, tc.index, tc.reason)
		wire, err := g.Canonical()
		if err != nil {
			t.Errorf("%s %s: a signed grant is not readable any more: %v", tc.field, tc.reason, err)
			continue
		}
		if _, err := Decode(wire); err != nil {
			t.Errorf("%s %s: %v", tc.field, tc.reason, err)
		}
	}

	draft := testDraft()
	draft.NotBefore, draft.NotAfter = testTime.Add(MaxLead), testTime.Add(MaxLead+MaxWindow)
	draft.Targets = append(draft.Targets, Target{Selector: Selector{Type: Domain, Domain: "*.city.kawasaki.jp"}})
	if _, err := New(draft, testTime); err != nil {
		t.Errorf("refused a grant at the limits: %v", err)
	}
}

func TestWideTargetMatchesNothing(t *testing.T) {
	g := Grant{Targets: []Target{{Selector: Selector{Type: Domain, Domain: "*.co.uk"}, Basis: Asserted},
		{Selector: Selector{Type: Domain, Domain: "*.compute-1.amazonaws.com"}, Basis: Asserted}}}
	for _, query := range []string{"example.co.uk", "https://ec2-192-0-2-1.compute-1.amazonaws.com/"} {
		if match, err := g.MatchTarget(query); err != nil || len(match.Targets) != 0 {
			t.Errorf("%s: matched %v, %v", query, match.Targets, err)
		}
	}
}

// A name can join the public suffix list after a grant was signed.
func TestGrantSurvivesNewSuffix(t *testing.T) {
	draft := testDraft()
	draft.OrgDomains = []string{"platform.example"}
	draft.Targets = []Target{
		{Selector: Selector{Type: Domain, Domain: "platform.example"}},
		{Selector: Selector{Type: Domain, Domain: "app.platform.example"}},
	}
	g, err := New(draft, testTime)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := g.Canonical()
	if err != nil {
		t.Fatal(err)
	}

	original := effectiveTLDPlusOne
	t.Cleanup(func() { effectiveTLDPlusOne = original })
	effectiveTLDPlusOne = func(name string) (string, error) {
		if name == "platform.example" {
			return "", errors.New("is a public suffix")
		}
		return original(name)
	}

	g, err = Decode(wire)
	if err != nil {
		t.Fatalf("a newer list makes a signed grant unreadable: %v", err)
	}
	assertFieldError(t, g.CheckIssuable(), "targets", 0, "domain_too_wide")
	for query, want := range map[string][]int{"platform.example": nil, "app.platform.example": {1}} {
		if match, err := g.MatchTarget(query); err != nil || !slices.Equal(match.Targets, want) {
			t.Errorf("%s: matched %v, %v, want %v", query, match.Targets, err, want)
		}
	}
	if basis := g.Targets[1].Selector.Basis(g.OrgDomains); basis != Asserted {
		t.Errorf("a public suffix still proves the basis %s", basis)
	}
}

func TestDisguised(t *testing.T) {
	for _, r := range "\u00ad\u034f\u061c\u115f\u180e\u200b\u200d\u200e\u2028\u2029\u202e\u2066\u2800\u3164\ufe0f\ufeff\U000e0041\U000e0100" {
		if !Disguised(r) {
			t.Errorf("%U passes as visible", r)
		}
	}
	for _, r := range "aZ0 é語ひ한ع\u0301\n\t–—😀" {
		if Disguised(r) {
			t.Errorf("%U is refused", r)
		}
	}
}

func TestActivities(t *testing.T) {
	want := []Activity{Recon, VulnScan, Exploit, SocialEngineering, Physical, DoS, CredentialAttacks, PostExploitation}
	if got := Activities(); !slices.Equal(got, want) {
		t.Errorf("activities = %v", got)
	}
	draft := testDraft()
	draft.Activities = Activities()
	if _, err := New(draft, testTime); err != nil {
		t.Errorf("a grant cannot list every activity: %v", err)
	}
	if Activity("no-such-activity").Known() || Activity("").Known() {
		t.Error("an unknown activity counts as known")
	}
}

func BenchmarkDecodeFullInternationalGrant(b *testing.B) {
	draft := testDraft()
	draft.OrgDomains, draft.Targets, draft.Exclusions = nil, nil, nil
	for i := range MaxTargets {
		domain := fmt.Sprintf("münchen-%03d.例え.example", i)
		draft.OrgDomains = append(draft.OrgDomains, domain)
		draft.Targets = append(draft.Targets, Target{Selector: Selector{Type: Domain, Domain: "*." + domain}})
		draft.Exclusions = append(draft.Exclusions, Exclusion{Type: Domain, Domain: "почта." + domain})
	}
	g, err := New(draft, testTime)
	if err != nil {
		b.Fatal(err)
	}
	wire, err := g.Canonical()
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := Decode(wire); err != nil {
			b.Fatal(err)
		}
	}
}
