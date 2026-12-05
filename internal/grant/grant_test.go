package grant

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestGrantCanonicalAndLimits(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	draft := Grant{
		OrgID: "org-1", OrgDomains: []string{"EXAMPLE.COM."},
		Tester:    Tester{Name: "Tester", PublicKey: make([]byte, ed25519.PublicKeySize)},
		Targets:   []Target{{Selector: Selector{Type: Domain, Domain: "*.ExAmPle.com."}}},
		NotBefore: now, NotAfter: now.Add(MaxWindow),
		Activities: []Activity{Recon}, Contact: "soc@example.com", Notes: strings.Repeat("é", MaxNotes),
	}
	g, err := New(draft, now)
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
	for _, modify := range []func(*Grant){
		func(g *Grant) { g.Notes += "é" },
		func(g *Grant) { g.NotAfter = g.NotAfter.Add(time.Nanosecond) },
		func(g *Grant) { g.Targets = make([]Target, MaxTargets+1) },
		func(g *Grant) { g.Constraints.Flags = []ConstraintFlag{BusinessHoursOnly} },
	} {
		invalid := g
		modify(&invalid)
		if err := invalid.Validate(); err == nil {
			t.Error("accepted grant beyond a schema limit")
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
		"https://example.com/a%252Fb", "https://example.com:0", "http://[fe80::1%25eth0]/"} {
		if _, err := ParseTarget(input); err == nil {
			t.Errorf("accepted ambiguous target %q", input)
		}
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
	if c.AllowsTime(start.Add(-time.Second)) || !c.AllowsTime(start) ||
		c.AllowsTime(start.Add(8*time.Hour)) {
		t.Fatal("business hours did not apply the local time and half-open boundaries")
	}
}
