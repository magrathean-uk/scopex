package grant

import (
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

type script struct {
	name  string
	table *unicode.RangeTable
}

// scripts lists every writing script. Common and Inherited characters, such as
// digits and marks, belong to no script and mix with all of them.
var scripts = func() []script {
	var list []script
	for name, table := range unicode.Scripts {
		if name != "Common" && name != "Inherited" {
			list = append(list, script{name, table})
		}
	}
	return list
}()

// jointScripts are the combinations that Unicode Technical Standard 39 permits
// in its "highly restrictive" profile. Japanese, Chinese and Korean names use
// them every day.
var jointScripts = [][]string{
	{"Latin", "Han", "Hiragana", "Katakana"},
	{"Latin", "Han", "Bopomofo"},
	{"Latin", "Han", "Hangul"},
}

// mixedScript reports whether any one label of a normalised host name mixes
// writing scripts in a way that ordinary names do not.
func mixedScript(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		if !strings.HasPrefix(label, "xn--") {
			continue
		}
		decoded, err := idna.Lookup.ToUnicode(label)
		if err != nil || mixedLabel(decoded) {
			return true
		}
	}
	return false
}

func mixedLabel(label string) bool {
	var found []string
	var last *unicode.RangeTable
	for _, r := range label {
		// Neighbouring characters mostly share a script, so the search through
		// all of them is rare.
		if (last != nil && unicode.Is(last, r)) || unicode.In(r, unicode.Common, unicode.Inherited) {
			continue
		}
		i := slices.IndexFunc(scripts, func(s script) bool { return unicode.Is(s.table, r) })
		if i < 0 {
			continue
		}
		last = scripts[i].table
		if !slices.Contains(found, scripts[i].name) {
			found = append(found, scripts[i].name)
		}
	}
	if len(found) < 2 {
		return false
	}
	return !slices.ContainsFunc(jointScripts, func(joint []string) bool {
		return !slices.ContainsFunc(found, func(name string) bool { return !slices.Contains(joint, name) })
	})
}
