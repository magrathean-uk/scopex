package verify

import (
	"slices"
	"testing"

	"github.com/magrathean-uk/scopex/internal/grant"
)

// A domain vouches for the signer keys only if it covers every matched target.
func TestIdentityDomainsCoverAllTargets(t *testing.T) {
	target := func(name string) grant.Target {
		return grant.Target{Basis: grant.OrgDomain, Selector: grant.Selector{Type: grant.Domain, Domain: name}}
	}
	for _, tc := range []struct {
		targets []string
		logged  []string
		want    []string
	}{
		{[]string{"a.example.test", "b.other.test"}, []string{"example.test", "other.test"}, nil},
		{[]string{"app.example.test", "www.example.test"}, []string{"app.example.test", "example.test"}, []string{"example.test"}},
		{[]string{"www.example.test", "app.example.test"}, []string{"app.example.test", "example.test"}, []string{"example.test"}},
		// A public suffix covers the names but proves no owner, so its DNS may
		// not accept a key.
		{[]string{"app.example.test", "www.example.test"}, []string{"test", "example.test"}, []string{"example.test"}},
	} {
		g := grant.Grant{Targets: []grant.Target{target(tc.targets[0]), target(tc.targets[1])}}
		got, ok := identityDomains(g, []int{0, 1}, tc.logged)
		if !slices.Equal(got, tc.want) || ok != (tc.want != nil) {
			t.Errorf("%v under %v: %v, %v", tc.targets, tc.logged, got, ok)
		}
	}
}
