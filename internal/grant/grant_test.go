package grant

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

func testDraft() Grant {
	return Grant{
		LogOrigin: "log.example.com/scopex", OrgID: "org-1", OrgDomains: []string{"EXAMPLE.COM."},
		Tester:    Tester{Name: "Tester", PublicKey: make([]byte, ed25519.PublicKeySize)},
		Targets:   []Target{{Selector: Selector{Type: Domain, Domain: "*.ExAmPle.com."}}},
		NotBefore: testTime, NotAfter: testTime.Add(MaxWindow),
		Activities: []Activity{Recon}, Contact: "soc@example.com", Notes: strings.Repeat("é", MaxNotes),
	}
}

func TestGrantCanonicalAndLimits(t *testing.T) {
	g, err := New(testDraft(), testTime)
	if err != nil {
		t.Fatal(err)
	}
	if g.OrgDomains[0] != "example.com" || g.Targets[0].Domain != "*.example.com" || g.Targets[0].Basis != OrgDomain {
		t.Fatal("New did not normalise the grant and infer its basis")
	}
	wire, err := g.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(wire); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		append([]byte(" "), wire...),
		bytes.Replace(wire, []byte(`"notes":`), []byte(`"Notes":`), 1),
		bytes.Replace(wire, []byte(`"notes":`), []byte(`"extra":0,"notes":`), 1),
		bytes.Replace(wire, []byte(`"notes":`), []byte(`"notes":"","notes":`), 1),
		bytes.Replace(wire, []byte("00Z"), []byte("00+00:00"), 1),
	} {
		if _, err := Decode(invalid); err == nil {
			t.Errorf("accepted malformed or noncanonical grant")
		}
	}
	exclusion := []Exclusion{{Type: Domain, Domain: "skip.example.com"}}
	full := g
	full.Targets, full.Exclusions = slices.Repeat(g.Targets, MaxTargets), slices.Repeat(exclusion, MaxTargets)
	if err := full.Validate(); err != nil {
		t.Errorf("rejected a grant at the target and exclusion limits: %v", err)
	}
	for i, modify := range []func(*Grant){
		func(g *Grant) { g.Notes += "é" },
		func(g *Grant) { g.NotAfter = g.NotAfter.Add(time.Nanosecond) },
		func(g *Grant) { g.Targets = slices.Repeat(g.Targets, MaxTargets+1) },
		func(g *Grant) { g.Exclusions = slices.Repeat(exclusion, MaxTargets+1) },
		func(g *Grant) { g.Constraints.Flags = []ConstraintFlag{BusinessHoursOnly} },
		func(g *Grant) { g.Constraints.Flags = []ConstraintFlag{"no-such-flag"} },
		func(g *Grant) { g.Constraints.Flags = []ConstraintFlag{NoDoS, NoDoS} },
		func(g *Grant) { g.Activities = []Activity{"no-such-activity"} },
		func(g *Grant) { g.Activities = []Activity{Recon, Recon} },
		func(g *Grant) { g.LogOrigin = "" },
		func(g *Grant) { g.LogOrigin = "log+1" },
		func(g *Grant) { g.V = LegacyVersion },
		func(g *Grant) { g.V = Version + 1 },
		func(g *Grant) { g.Targets = []Target{{Selector: g.Targets[0].Selector}} },
	} {
		invalid := g
		modify(&invalid)
		if err := invalid.Validate(); err == nil {
			t.Errorf("case %d: accepted grant beyond a schema limit", i)
		}
	}
	for _, selector := range []Selector{
		{Type: Domain, Domain: "other.example"},
		{Type: CIDR, CIDR: "192.0.2.0/24"},
		{Type: CloudAccount, Provider: "aws", AccountID: "123"},
		// A name that only ends in the same letters is not below the domain.
		{Type: Domain, Domain: "badexample.com"},
	} {
		claimed := g
		claimed.Targets = []Target{{Selector: selector, Basis: Asserted}}
		if err := claimed.Validate(); err != nil {
			t.Fatalf("rejected asserted %s target: %v", selector.Type, err)
		}
		claimed.Targets = []Target{{Selector: selector, Basis: OrgDomain}}
		if err := claimed.Validate(); err == nil {
			t.Errorf("accepted a false org-domain label on a %s target", selector.Type)
		}
	}
}

func TestTargetMatching(t *testing.T) {
	for _, tc := range []struct {
		s    Selector
		q    string
		want bool
	}{
		{Selector{Type: Domain, Domain: "*.EXAMPLE.com."}, "https://a.example.com:443/x", true},
		{Selector{Type: Domain, Domain: "*.example.com"}, "example.com", false},
		{Selector{Type: Domain, Domain: "*.example.com"}, "a.b.example.com", false},
		{Selector{Type: Domain, Domain: "*.example.com"}, "a.example.com.evil.test", false},
		{Selector{Type: Domain, Domain: "BÜCHER.example."}, "xn--bcher-kva.example", true},
		{Selector{Type: URL, Scheme: "HTTPS", Host: "Example.COM.", Port: 443, PathPrefix: "/private/"}, "https://example.com/private/x", true},
		{Selector{Type: URL, Scheme: "https", Host: "example.com", PathPrefix: "/private"}, "https://example.com/private-assets", false},
		{Selector{Type: URL, Scheme: "https", Host: "example.com", PathPrefix: "/private"}, "https://example.com:444/private", false},
		{Selector{Type: URL, Scheme: "http", Host: "[2001:0db8::1]"}, "http://[2001:db8::1]:80", true},
		{Selector{Type: CIDR, CIDR: "192.0.2.1/25"}, "192.0.2.127", true},
		{Selector{Type: CIDR, CIDR: "192.0.2.1/25"}, "http://[::ffff:192.0.2.127]/", true},
		{Selector{Type: CIDR, CIDR: "192.0.2.1/25"}, "192.0.2.128", false},
		{Selector{Type: CIDR, CIDR: "2001:db8::1/127"}, "2001:db8::1", true},
		{Selector{Type: CIDR, CIDR: "2001:db8::1/127"}, "2001:db8::2", false},
		{Selector{Type: CloudAccount, Provider: "AWS", AccountID: "A"}, "cloud-account:aws:A", true},
		{Selector{Type: App, Store: "Apple", BundleID: "com.Example.App"}, "app:apple:com.example.app", false},
	} {
		s, err := tc.s.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		q, err := ParseTarget(tc.q)
		if err != nil {
			t.Fatal(err)
		}
		if s.Matches(q) != tc.want {
			t.Errorf("%+v matches %q, want %v", tc.s, tc.q, tc.want)
		}
	}
	for _, input := range []string{"127.1", "0x7f000001", "2130706433", "*.example.com",
		"https://user@example.com/", "https://example.com/a%2Fb", "https://example.com/a/%2e%2e",
		"https://example.com/a/..%20/b", "https://example.com/a/.%20%20/b",
		"https://example.com/a%252Fb", "https://example.com:0", "http://[fe80::1%25eth0]/"} {
		if _, err := ParseTarget(input); err == nil {
			t.Errorf("accepted ambiguous target %q", input)
		}
	}
	// Trailing spaces make a query ambiguous but leave a signed selector valid.
	if _, err := (Selector{Type: URL, Scheme: "https", Host: "example.com", PathPrefix: "/a/.. /b"}).Normalize(); err != nil {
		t.Errorf("rejected a selector that may already be signed: %v", err)
	}
	app := Grant{Targets: []Target{{Selector: Selector{Type: URL, Scheme: "https", Host: "example.com", PathPrefix: "/app"}}}}
	if match, err := app.MatchTarget("https://example.com/app/..%20/admin"); err == nil || len(match.Targets) != 0 {
		t.Error("a parent segment with a trailing space matched the prefix it leaves")
	}
	g := Grant{
		Targets:    []Target{{Selector: Selector{Type: Domain, Domain: "*.example.com"}}},
		Exclusions: []Exclusion{{Type: Domain, Domain: "skip.example.com"}},
	}
	q, err := ParseTarget("https://skip.example.com/")
	if err != nil || !g.Match(q).Excluded || len(g.Match(q).Targets) != 0 {
		t.Fatal("exclusion did not win")
	}
	q, err = ParseTarget("pаypal.example")
	if err != nil || !q.MixedScript {
		t.Fatal("mixed-script label went unflagged")
	}
}

func TestBusinessHours(t *testing.T) {
	c := Constraints{Flags: []ConstraintFlag{BusinessHoursOnly}, BusinessHours: &BusinessHours{
		Timezone: "Europe/London", Start: "09:00", End: "17:00",
	}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 7, 1, 8, 0, 0, 0, time.UTC)
	for at, want := range map[time.Time]bool{
		start.Add(-time.Second):               false,
		start:                                 true,
		start.Add(8 * time.Hour):              false,
		start.AddDate(0, 0, 3):                true, // a Saturday: the hours apply to every day
		start.AddDate(0, 6, 0):                false,
		start.AddDate(0, 6, 0).Add(time.Hour): true,
	} {
		if allowed, known := c.AllowsTime(at); allowed != want || !known {
			t.Errorf("AllowsTime(%v) = %v, %v", at, allowed, known)
		}
	}
	c.BusinessHours.Timezone = "Europe/Nowhere"
	if err := c.validate(); err != nil {
		t.Errorf("a zone that this build lacks makes a signed grant unreadable: %v", err)
	}
	if allowed, known := c.AllowsTime(start); allowed || known {
		t.Error("an unknown time zone allowed a time or passed as known")
	}
}
