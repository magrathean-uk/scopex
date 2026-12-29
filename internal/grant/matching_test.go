package grant

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// syntheticDomains returns n names, then example.test and test.
func syntheticDomains(n int) []string {
	domains := make([]string, 0, n+2)
	for i := range n {
		domains = append(domains, fmt.Sprintf("d%03d.example", i))
	}
	return append(domains, "example.test", "test")
}

// matchGrant holds one target and n exclusions of every kind around it.
func matchGrant(n int) Grant {
	url := func(scheme, host string, port uint16, path string) Selector {
		return Selector{Type: URL, Scheme: scheme, Host: host, Port: port, PathPrefix: path}
	}
	g := Grant{Targets: []Target{
		{Selector: url("https", "app.example.test", 0, "/")},
		{Selector: Selector{Type: Domain, Domain: "app.example.test"}},
		{Selector: Selector{Type: CIDR, CIDR: "192.0.2.0/24"}},
	}}
	for i := range n {
		path := fmt.Sprintf("/area%03d/admin", i)
		g.Exclusions = append(g.Exclusions,
			url("https", "app.example.test", 0, path),
			url("http", "app.example.test", 0, path),
			url("https", "app.example.test", 8443, path),
			url("https", "other.example.test", 0, path))
	}
	g.Exclusions = append(g.Exclusions,
		url("https", "app.example.test", 0, "/Ｓtraße/panel."),
		Selector{Type: Domain, Domain: "excluded.example.test"},
		Selector{Type: CIDR, CIDR: "192.0.2.128/25"})
	return g
}

var matchInputs = []string{
	"app.example.test", "excluded.example.test", "192.0.2.1", "192.0.2.200",
	"https://app.example.test/", "https://app.example.test/area000", "https://app.example.test/area000/admin",
	"https://app.example.test/AREA000/Admin/x", "https://app.example.test/area000/admin. /x",
	"https://app.example.test/area000/x/../admin", "https://app.example.test/area000//admin",
	"https://app.example.test:8443/area000/admin", "http://app.example.test/area000", "https://app.example.test:9000/area000/admin",
	"https://other.example.test/area000/admin", "https://app.example.test/strasse/panel",
	"https://app.example.test/Ｓtraße/panel", "https://app.example.test/x/../y", "https://app.example.test/a%2fb",
	"cloud-account:aws:1", "not a target", "",
}

// referenceMatch states the rules of Match plainly, reading every path anew.
func referenceMatch(g Grant, input string) (Match, error) {
	q, err := parseTarget(input)
	if err != nil {
		return Match{}, err
	}
	result := Match{MixedScript: q.MixedScript}
	for _, e := range g.Exclusions {
		if e.Matches(q) || e.Type == URL && e.matchesURLOrigin(q) && readPath(q.path).under(readPath(e.PathPrefix)) {
			result.Excluded, result.PartialExclusions, result.ExclusionsBelow = true, nil, nil
			return result, nil
		}
		if e.Type != URL || e.Host != q.host {
			continue
		}
		switch {
		case q.kind == Domain || readPath(q.path).under(readPath(e.PathPrefix)):
			result.PartialExclusions = append(result.PartialExclusions, e)
		case readPath(e.PathPrefix).under(readPath(q.path)):
			result.ExclusionsBelow = append(result.ExclusionsBelow, e)
		}
	}
	if q.pathAlias {
		return Match{}, errAmbiguousPath
	}
	for i, t := range g.Targets {
		if t.Matches(q) && !t.widerThanRegistrable() {
			result.Targets = append(result.Targets, i)
		}
	}
	return result, nil
}

func TestMatchTargetAgainstPlainRules(t *testing.T) {
	for _, n := range []int{0, 1, 3, 60} {
		g := matchGrant(n)
		for _, input := range matchInputs {
			want, wantErr := referenceMatch(g, input)
			got, err := g.MatchTarget(input)
			if !reflect.DeepEqual(got, want) || fmt.Sprint(err) != fmt.Sprint(wantErr) || errors.Is(err, errAmbiguousPath) != errors.Is(wantErr, errAmbiguousPath) {
				t.Errorf("%d, %q:\n got %+v, %v\nwant %+v, %v", n, input, got, err, want, wantErr)
			}
		}
	}
}

func TestBasisAgainstPlainRules(t *testing.T) {
	hosts := []string{"example.test", "app.example.test", "notexample.test", "test", "d000.example", "192.0.2.1", "2001:db8::1"}
	var selectors []Selector
	for _, host := range hosts {
		selectors = append(selectors, Selector{Type: URL, Scheme: "https", Host: host, PathPrefix: "/"})
		if _, err := netip.ParseAddr(host); err != nil {
			selectors = append(selectors, Selector{Type: Domain, Domain: host}, Selector{Type: Domain, Domain: "*." + host})
		}
	}
	selectors = append(selectors, Selector{Type: CIDR, CIDR: "192.0.2.0/24"})
	for _, domains := range [][]string{nil, {"test"}, {"example.test"}, syntheticDomains(1), syntheticDomains(99)} {
		for _, s := range selectors {
			var want []string
			for _, d := range domains {
				if s.liesUnder(d) && hasRegistrableDomain(d) {
					want = append(want, d)
				}
			}
			basis := Asserted
			if want != nil {
				basis = OrgDomain
			}
			if got := s.Basis(domains); got != basis {
				t.Errorf("%+v under %v: %s", s, domains, got)
			}
			if got := s.ProvingDomains(domains); !slices.Equal(got, want) {
				t.Errorf("%+v under %v: proved by %v, want %v", s, domains, got, want)
			}
		}
	}
}

// The host of a URL selector is read once, however many domains there are.
func TestBasisReadsTheHostOnce(t *testing.T) {
	s := Selector{Type: URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/"}
	allocs := func(n int) float64 {
		domains := syntheticDomains(n)
		return testing.AllocsPerRun(100, func() { s.Basis(domains) })
	}
	if few, many := allocs(1), allocs(100); many > few {
		t.Errorf("%v allocations with 1 other domain, %v with 100", few, many)
	}
}

// Each URL exclusion path is read once in a match.
func TestMatchReadsAnExclusionOnce(t *testing.T) {
	const path, n = "/area000/admin", 200
	q, err := parseTarget("https://app.example.test/public")
	if err != nil {
		t.Fatal(err)
	}
	g := Grant{Exclusions: slices.Repeat([]Exclusion{{Type: URL, Scheme: "https", Host: "app.example.test", PathPrefix: path}}, n)}
	one := testing.AllocsPerRun(100, func() { readPath(path) })
	all := testing.AllocsPerRun(20, func() { g.Match(q) })
	if limit := one*n + 20; all > limit {
		t.Errorf("%v allocations for %d exclusions, one reading takes %v", all, n, one)
	}
}

func BenchmarkBasis(b *testing.B) {
	s := Selector{Type: URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/"}
	for _, n := range []int{1, 100} {
		domains := syntheticDomains(n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s.Basis(domains)
			}
		})
	}
}

func BenchmarkMatchURLExclusions(b *testing.B) {
	for _, n := range []int{1, 100} {
		g := matchGrant(n)
		input := "https://app.example.test/" + strings.Repeat("p/", 4)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := g.MatchTarget(input); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
