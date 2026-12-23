package oracle

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/magrathean-uk/scopex/internal/grant"
)

// Scope reads one input of three lines, target selector, exclusion selector and
// query, and reports whether a grant with that scope authorises the query. An
// input that does not parse authorises nothing. The error is a violation of the
// scope rules.
func Scope(input []byte) (authorised bool, violation error) {
	lines := strings.Split(string(input), "\n")
	if len(lines) != 3 {
		return false, nil
	}
	target, err := grant.ParseSelector(lines[0])
	if err != nil {
		return false, nil
	}
	exclusion, err := grant.ParseSelector(lines[1])
	if err != nil {
		return false, nil
	}
	query := lines[2]
	g := grant.Grant{Targets: []grant.Target{{Selector: target}}, Exclusions: []grant.Exclusion{exclusion}}
	match, err := g.MatchTarget(query)
	// The verifier gives an authorising status under these conditions only.
	authorised = err == nil && !match.Excluded && len(match.Targets) != 0 && len(match.PartialExclusions) == 0
	if !authorised {
		return false, nil
	}
	return true, scopeViolation(target, exclusion, query)
}

// scopeViolation checks a query that was authorised against a second reading of
// the scope rules.
func scopeViolation(target, exclusion grant.Selector, query string) error {
	if covers(exclusion, query, true) {
		return fmt.Errorf("SCOPE: %q is authorised although the exclusion %+v covers it", query, exclusion)
	}
	if !covers(target, query, false) {
		return fmt.Errorf("SCOPE: %q is authorised although the target %+v does not cover it", query, target)
	}
	return nil
}

// covers is a plain reading of the scope rules in docs/WIRE.md that shares no
// matching code with the grant package. It only has to be right for queries that
// the verifier authorises, so it leaves out what is refused earlier, and the
// further spellings that an exclusion also covers.
func covers(s grant.Selector, query string, exclusion bool) bool {
	for _, kind := range []grant.TargetType{grant.CloudAccount, grant.App} {
		rest, ok := strings.CutPrefix(query, string(kind)+":")
		if !ok {
			continue
		}
		namespace, id, _ := strings.Cut(rest, ":")
		if kind == grant.CloudAccount {
			return s.Type == kind && strings.EqualFold(namespace, s.Provider) && id == s.AccountID
		}
		return s.Type == kind && strings.EqualFold(namespace, s.Store) && id == s.BundleID
	}

	host := query
	var u *url.URL
	if strings.Contains(query, "://") {
		var err error
		if u, err = url.Parse(query); err != nil {
			return false
		}
		host = u.Hostname()
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err == nil {
		addr = addr.Unmap()
		host = addr.String()
	} else if host, _, err = grant.NormalizeDomain(host); err != nil {
		return false
	}

	switch s.Type {
	case grant.Domain:
		if base, wildcard := strings.CutPrefix(s.Domain, "*."); wildcard {
			_, parent, _ := strings.Cut(host, ".")
			return !addr.IsValid() && parent == base
		}
		return host == s.Domain
	case grant.CIDR:
		prefix, err := netip.ParsePrefix(s.CIDR)
		return err == nil && addr.IsValid() && prefix.Contains(addr)
	case grant.URL:
		if host != s.Host {
			return false
		}
		if u == nil {
			return exclusion // part of the host is excluded, so the host as a whole is not free
		}
		if !strings.EqualFold(u.Scheme, s.Scheme) || port(u.Port(), s.Scheme) != port(strconv.Itoa(int(s.Port)), s.Scheme) {
			return false
		}
		if exclusion {
			return pathUnder(path.Clean("/"+u.Path), s.PathPrefix, strings.EqualFold)
		}
		return pathUnder(u.Path, s.PathPrefix, func(a, b string) bool { return a == b })
	default:
		return false
	}
}

func port(text, scheme string) int {
	number, _ := strconv.Atoi(text)
	switch {
	case number != 0:
		return number
	case scheme == "https":
		return 443
	default:
		return 80
	}
}

// pathUnder reports whether a path is the prefix or lies below it, segment by segment.
func pathUnder(full, prefix string, equal func(a, b string) bool) bool {
	segments := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == '/' }) }
	parts, want := segments(full), segments(prefix)
	if len(parts) < len(want) {
		return false
	}
	for i := range want {
		if !equal(parts[i], want[i]) {
			return false
		}
	}
	return true
}
