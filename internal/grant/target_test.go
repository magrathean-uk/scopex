package grant

import (
	"slices"
	"testing"
)

// The same application often answers on another scheme or port, and a tool that
// starts at a URL often walks down from it.
func TestURLExclusionReach(t *testing.T) {
	g := Grant{
		Targets: []Target{{Selector: Selector{Type: Domain, Domain: "*.example.com"}}},
		Exclusions: []Exclusion{
			{Type: URL, Scheme: "https", Host: "shop.example.com", PathPrefix: "/app/admin"},
			{Type: URL, Scheme: "https", Host: "metrics.example.com", Port: 9090, PathPrefix: "/"},
		},
	}
	const none, excluded, partial, below = "none", "excluded", "partial", "below"
	for query, want := range map[string]string{
		"https://shop.example.com/app/admin":        excluded,
		"https://shop.example.com/APP//admin./x":    excluded,
		"http://shop.example.com/app/admin":         partial,
		"http://shop.example.com/App/Admin/users":   partial,
		"https://shop.example.com:8443/app/admin":   partial,
		"shop.example.com":                          partial,
		"https://shop.example.com/":                 below,
		"https://shop.example.com/app":              below,
		"http://shop.example.com:8080/APP/":         below,
		"https://shop.example.com/app/administrate": none,
		"https://shop.example.com/other":            none,
		"https://www.example.com/app/admin":         none,
		"www.example.com":                           none,
		"https://metrics.example.com:9090/x":        excluded,
		"https://metrics.example.com/x":             partial,
	} {
		match, err := g.MatchTarget(query)
		if err != nil {
			t.Errorf("%s: %v", query, err)
			continue
		}
		got := none
		switch {
		case match.Excluded:
			got = excluded
		case len(match.PartialExclusions) != 0:
			got = partial
		case len(match.ExclusionsBelow) != 0:
			got = below
		}
		if got != want {
			t.Errorf("%s: %s, want %s", query, got, want)
		}
		if match.Excluded != (len(match.Targets) == 0) {
			t.Errorf("%s: excluded %v with targets %v", query, match.Excluded, match.Targets)
		}
	}

	// An exact exclusion wins even after a weaker overlap was found.
	g.Exclusions = append(g.Exclusions, Exclusion{Type: Domain, Domain: "shop.example.com"})
	match, err := g.MatchTarget("http://shop.example.com/app/admin")
	if err != nil || !match.Excluded || len(match.PartialExclusions)+len(match.ExclusionsBelow)+len(match.Targets) != 0 {
		t.Errorf("exclusion did not win: %+v, %v", match, err)
	}
}

func TestMixedScript(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com":         false,
		"bücher-24.example":   false,
		"пример.example":      false,
		"例えば.example":         false, // Han and Hiragana
		"東京タワーnews.example":   false, // Han, Katakana and Latin
		"한국漢字.example":        false, // Hangul and Han
		"漢字ㄅㄆ.example":        false, // Han and Bopomofo
		"пример.bücher.例え.jp": false, // one script for each label
		"pаypal.example":      true,  // Latin with a Cyrillic letter
		"αbc.example":         true,  // Greek and Latin
		"한글ひらがな.example":      true,  // Hangul and Hiragana
		"東京п.example":         true,  // Han and Cyrillic
	} {
		q, err := ParseTarget("https://" + host + "/")
		if err != nil {
			t.Errorf("%s: %v", host, err)
			continue
		}
		if q.MixedScript != want {
			t.Errorf("%s: mixed script %v, want %v", host, q.MixedScript, want)
		}
		if _, mixed, err := NormalizeDomain(host); err != nil || mixed != want {
			t.Errorf("%s: NormalizeDomain reports %v, %v", host, mixed, err)
		}
	}
}

func TestLiesUnder(t *testing.T) {
	selectors := []Selector{
		{Type: Domain, Domain: "example.com"},
		{Type: Domain, Domain: "*.example.com"},
		{Type: URL, Scheme: "https", Host: "a.example.com"},
		{Type: Domain, Domain: "badexample.com"},
		{Type: CIDR, CIDR: "192.0.2.0/24"},
		{Type: App, Store: "ios", BundleID: "example.com"},
	}
	var got []bool
	for _, s := range selectors {
		got = append(got, s.liesUnder("example.com"))
	}
	if !slices.Equal(got, []bool{true, true, true, false, false, false}) {
		t.Errorf("liesUnder = %v", got)
	}
}
