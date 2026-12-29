package verify

import (
	"fmt"
	"slices"
	"testing"

	"github.com/magrathean-uk/scopex/internal/grant"
)

// The host of a URL target is read once for all logged domains.
func TestIdentityDomainsReadsTheHostOnce(t *testing.T) {
	g := grant.Grant{Targets: []grant.Target{{Basis: grant.OrgDomain,
		Selector: grant.Selector{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/"}}}}
	logged := func(others int) []string {
		var domains []string
		for i := range others {
			domains = append(domains, fmt.Sprintf("d%03d.example", i))
		}
		return append(domains, "example.test")
	}
	allocs := func(domains []string) float64 {
		if got, ok := identityDomains(g, []int{0}, domains); !ok || !slices.Equal(got, []string{"example.test"}) {
			t.Fatalf("identity domains: %v, %v", got, ok)
		}
		return testing.AllocsPerRun(100, func() { identityDomains(g, []int{0}, domains) })
	}
	if few, many := allocs(logged(1)), allocs(logged(99)); many > few {
		t.Errorf("%v allocations with 1 other domain, %v with 99", few, many)
	}
}
