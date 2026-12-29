package grant

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

type TargetType string

const (
	Domain       TargetType = "domain"
	URL          TargetType = "url"
	CIDR         TargetType = "cidr"
	CloudAccount TargetType = "cloud-account"
	App          TargetType = "app"
)

type Basis string

const (
	OrgDomain Basis = "org-domain"
	Asserted  Basis = "asserted"
)

// Selector is the tagged union shared by targets and exclusions.
// Port is 0 for the default port and for every type without a port. That 0 is
// written into the signed bytes of every selector, so the tag must not omit it.
type Selector struct {
	Type       TargetType `json:"type"`
	Domain     string     `json:"domain,omitempty"`
	Scheme     string     `json:"scheme,omitempty"`
	Host       string     `json:"host,omitempty"`
	Port       uint16     `json:"port"`
	PathPrefix string     `json:"path_prefix,omitempty"`
	CIDR       string     `json:"cidr,omitempty"`
	Provider   string     `json:"provider,omitempty"`
	AccountID  string     `json:"account_id,omitempty"`
	Store      string     `json:"store,omitempty"`
	BundleID   string     `json:"bundle_id,omitempty"`
}

type Target struct {
	Selector
	Basis Basis `json:"basis"`
}

type Exclusion = Selector

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var numericLabel = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)
var opaquePart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// NormalizeDomain returns a DNS hostname in lowercase ASCII IDNA form.
// It reports whether any one label mixes writing scripts.
func NormalizeDomain(input string) (domain string, mixed bool, err error) {
	domain, err = normalizeDomain(input)
	if err != nil {
		return "", false, err
	}
	return domain, mixedScript(domain), nil
}

func normalizeDomain(input string) (string, error) {
	if input == "" || len(input) > 1024 || !utf8.ValidString(input) {
		return "", reasonInvalidDomain
	}
	domain, err := idna.Lookup.ToASCII(input)
	if err != nil {
		return "", reasonInvalidDomain
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	labels := strings.Split(domain, ".")
	if len(domain) > 253 || numericLabel.MatchString(labels[len(labels)-1]) {
		return "", reasonInvalidDomain
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return "", reasonInvalidDomain
		}
		if strings.HasPrefix(label, "xn--") {
			if _, err := idna.Lookup.ToUnicode(label); err != nil {
				return "", reasonInvalidDomain
			}
		}
	}
	return domain, nil
}

// NormalizeDomains checks and normalises a bounded, duplicate-free domain list.
func NormalizeDomains(domains []string) ([]string, error) {
	result, _, err := normalizeDomains(domains)
	return result, err
}

// normalizeDomains also returns the position of the wrong domain, or -1.
func normalizeDomains(domains []string) ([]string, int, error) {
	if len(domains) == 0 {
		return nil, -1, reasonRequired
	}
	if len(domains) > MaxTargets {
		return nil, -1, reasonTooMany
	}
	result := make([]string, len(domains))
	seen := make(map[string]bool, len(domains))
	for i, input := range domains {
		name, err := normalizeDomain(input)
		if err != nil {
			return nil, i, err
		}
		if seen[name] {
			return nil, i, reasonDuplicate
		}
		result[i] = name
		seen[name] = true
	}
	return result, -1, nil
}

// Normalize returns the unique wire spelling of a selector.
func (s Selector) Normalize() (Selector, error) {
	r := Selector{Type: s.Type}
	fields := Selector{Type: s.Type}
	switch s.Type {
	case Domain:
		fields.Domain = s.Domain
		host := strings.TrimPrefix(s.Domain, "*.")
		normal, err := normalizeDomain(host)
		if err != nil {
			return Selector{}, err
		}
		r.Domain = normal
		if host != s.Domain {
			r.Domain = "*." + normal
		}
	case URL:
		fields.Scheme, fields.Host, fields.Port, fields.PathPrefix = s.Scheme, s.Host, s.Port, s.PathPrefix
		r.Scheme = strings.ToLower(s.Scheme)
		if r.Scheme != "http" && r.Scheme != "https" {
			return Selector{}, reasonInvalidScheme
		}
		host, err := normalizeHost(s.Host)
		if err != nil {
			return Selector{}, err
		}
		r.Host, r.Port = host, s.Port
		if r.Port == defaultPort(r.Scheme) {
			r.Port = 0
		}
		r.PathPrefix = s.PathPrefix
		if r.PathPrefix == "" {
			r.PathPrefix = "/"
		}
		if !validPath(r.PathPrefix) {
			return Selector{}, reasonInvalidPath
		}
		if r.PathPrefix != "/" {
			r.PathPrefix = strings.TrimSuffix(r.PathPrefix, "/")
		}
	case CIDR:
		fields.CIDR = s.CIDR
		prefix, err := netip.ParsePrefix(s.CIDR)
		if err != nil {
			return Selector{}, reasonInvalidCIDR
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return Selector{}, reasonInvalidCIDR
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		r.CIDR = prefix.Masked().String()
	case CloudAccount:
		fields.Provider, fields.AccountID = s.Provider, s.AccountID
		if !opaquePart.MatchString(s.Provider) || !opaquePart.MatchString(s.AccountID) {
			return Selector{}, reasonInvalidAccount
		}
		r.Provider, r.AccountID = strings.ToLower(s.Provider), s.AccountID
	case App:
		fields.Store, fields.BundleID = s.Store, s.BundleID
		if !opaquePart.MatchString(s.Store) || !opaquePart.MatchString(s.BundleID) {
			return Selector{}, reasonInvalidApp
		}
		r.Store, r.BundleID = strings.ToLower(s.Store), s.BundleID
	default:
		return Selector{}, reasonUnknownTargetType
	}
	if s != fields {
		return Selector{}, reasonWrongTargetFields
	}
	return r, nil
}

func normalizeHost(input string) (string, error) {
	s := input
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	return normalizeDomain(input)
}

func validPath(path string) bool {
	if strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return safePath(path)
}

// spacedDotSegment finds dot segments that some servers recognise only after
// dropping trailing spaces. validPath leaves them alone, so that selectors
// already signed stay valid.
func spacedDotSegment(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if part = strings.TrimRight(part, " "); part == "." || part == ".." {
			return true
		}
	}
	return false
}

func safePath(path string) bool {
	return len(path) <= 2048 && strings.HasPrefix(path, "/") &&
		!strings.ContainsAny(path, "\\%?#;") && ValidText(path, 2048, false)
}

func defaultPort(scheme string) uint16 {
	if scheme == "https" {
		return 443
	}
	return 80
}

// cidrTooWide limits the address range of a target. Exclusions can cover wider
// ranges. Normalize has already converted IPv4-mapped CIDRs to native IPv4.
func (s Selector) cidrTooWide() bool {
	if s.Type != CIDR {
		return false
	}
	prefix, err := netip.ParsePrefix(s.CIDR)
	if err != nil {
		return true
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() < 16
	}
	return prefix.Bits() < 48
}

// widerThanRegistrable reports a named target that covers hosts of more than one
// owner. The answer depends on the public suffix list in this build.
func (s Selector) widerThanRegistrable() bool {
	name, ok := s.dnsName()
	if !ok {
		return false
	}
	if s.Type == Domain && name != s.Domain {
		// Every name under a wildcard suffix such as *.kawasaki.jp is a suffix
		// itself, although kawasaki.jp is not.
		return !hasRegistrableDomain(name) || !hasRegistrableDomain("x."+name)
	}
	return !hasRegistrableDomain(name)
}

// dnsName returns the host name of a domain or URL selector without a wildcard.
func (s Selector) dnsName() (name string, ok bool) {
	switch s.Type {
	case Domain:
		return strings.TrimPrefix(s.Domain, "*."), true
	case URL:
		_, err := netip.ParseAddr(s.Host)
		return s.Host, err != nil
	default:
		return "", false
	}
}

// effectiveTLDPlusOne is a variable so that a test can change the list.
var effectiveTLDPlusOne = publicsuffix.EffectiveTLDPlusOne

func hasRegistrableDomain(host string) bool {
	_, err := effectiveTLDPlusOne(host)
	return err == nil
}

// ParentDomains returns the names above a normalised domain up to its
// registrable domain, which comes first. One owner holds all of them. A
// registrable domain and a public suffix have none.
func ParentDomains(domain string) []string {
	registrable, err := effectiveTLDPlusOne(domain)
	if err != nil {
		return nil
	}
	var parents []string
	for domain != registrable {
		_, domain, _ = strings.Cut(domain, ".")
		parents = append(parents, domain)
	}
	slices.Reverse(parents)
	return parents
}

// liesUnder reports a selector whose host name is the domain or a name below it.
func (s Selector) liesUnder(domain string) bool {
	name, ok := s.dnsName()
	return ok && nameUnder(name, domain)
}

// liesUnderAny is liesUnder for a list. It reads the host name once.
func (s Selector) liesUnderAny(domains []string) bool {
	name, ok := s.dnsName()
	return ok && slices.ContainsFunc(domains, func(domain string) bool { return nameUnder(name, domain) })
}

func nameUnder(name, domain string) bool {
	rest, ok := strings.CutSuffix(name, domain)
	return ok && (rest == "" || strings.HasSuffix(rest, "."))
}

// Basis classifies the selector against verified organisation domains. A public
// suffix proves nothing about the names below it, so the answer depends on the
// list in this build.
func (s Selector) Basis(domains []string) Basis {
	name, ok := s.dnsName()
	if ok && slices.ContainsFunc(domains, func(domain string) bool { return proves(name, domain) }) {
		return OrgDomain
	}
	return Asserted
}

// ProvingDomains returns those of the verified domains that each give the
// selector the org-domain basis on their own.
func (s Selector) ProvingDomains(domains []string) []string {
	name, ok := s.dnsName()
	if !ok {
		return nil
	}
	var proving []string
	for _, domain := range domains {
		if proves(name, domain) {
			proving = append(proving, domain)
		}
	}
	return proving
}

func proves(name, domain string) bool {
	return nameUnder(name, domain) && hasRegistrableDomain(domain)
}

// Query is a parsed concrete target. Construct it with ParseTarget.
type Query struct {
	kind        TargetType
	host        string
	ip          netip.Addr
	scheme      string
	port        uint16
	path        string
	pathAlias   bool
	namespace   string
	id          string
	MixedScript bool
}

// ParseTarget accepts DNS names, IP literals, HTTP(S) URLs, cloud-account:provider:id
// and app:store:bundle-id.
func ParseTarget(input string) (Query, error) {
	q, err := parseTarget(input)
	if err == nil && q.pathAlias {
		return Query{}, errAmbiguousPath
	}
	return q, err
}

func parseTarget(input string) (Query, error) {
	if len(input) > 8192 || !ValidText(input, 8192, false) || strings.TrimSpace(input) != input {
		return Query{}, errors.New("invalid concrete target")
	}
	for _, kind := range []TargetType{CloudAccount, App} {
		rest, found := strings.CutPrefix(input, string(kind)+":")
		if !found {
			continue
		}
		namespace, id, ok := strings.Cut(rest, ":")
		if !ok || !opaquePart.MatchString(namespace) || !opaquePart.MatchString(id) {
			return Query{}, errors.New("invalid concrete target identifier")
		}
		return Query{kind: kind, namespace: strings.ToLower(namespace), id: id}, nil
	}
	if strings.Contains(input, "://") {
		return parseURL(input)
	}
	host, err := normalizeHost(input)
	if err != nil {
		return Query{}, err
	}
	ip, _ := netip.ParseAddr(host)
	return Query{kind: Domain, host: host, ip: ip, MixedScript: mixedScript(host)}, nil
}

var errAmbiguousPath = errors.New("ambiguous URL target path")

func parseURL(input string) (Query, error) {
	u, err := url.Parse(input)
	if err != nil || u.User != nil || strings.Contains(input, "#") || u.Host == "" ||
		strings.HasSuffix(u.Host, ":") || (strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[")) {
		return Query{}, errors.New("invalid URL target")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Query{}, errors.New("invalid URL target scheme")
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return Query{}, err
	}
	ip, _ := netip.ParseAddr(host)
	if strings.HasPrefix(u.Host, "[") && !strings.Contains(u.Hostname(), ":") {
		return Query{}, errors.New("invalid bracketed URL host")
	}
	port := defaultPort(scheme)
	if raw := u.Port(); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || n == 0 {
			return Query{}, errors.New("invalid URL target port")
		}
		port = uint16(n)
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	escaped := strings.ToLower(u.EscapedPath())
	if !safePath(path) || strings.Contains(escaped, "%2f") ||
		strings.Contains(escaped, "%5c") {
		return Query{}, errAmbiguousPath
	}
	return Query{kind: URL, host: host, ip: ip, scheme: scheme, port: port,
		path: path, pathAlias: !validPath(path) || spacedDotSegment(path), MixedScript: mixedScript(host)}, nil
}

// Matches reports whether the normalised selector covers the parsed concrete target.
func (s Selector) Matches(q Query) bool {
	switch s.Type {
	case Domain:
		if q.host == "" || q.ip.IsValid() {
			return false
		}
		base, wildcard := strings.CutPrefix(s.Domain, "*.")
		if !wildcard {
			return q.host == base
		}
		label, ok := strings.CutSuffix(q.host, "."+base)
		return ok && label != "" && !strings.Contains(label, ".")
	case URL:
		return s.matchesURLOrigin(q) &&
			(s.PathPrefix == "/" || q.path == s.PathPrefix || strings.HasPrefix(q.path, s.PathPrefix+"/"))
	case CIDR:
		prefix, err := netip.ParsePrefix(s.CIDR)
		return err == nil && prefix.Contains(q.ip)
	case CloudAccount:
		return q.kind == CloudAccount && q.namespace == s.Provider && q.id == s.AccountID
	case App:
		return q.kind == App && q.namespace == s.Store && q.id == s.BundleID
	default:
		return false
	}
}

func (s Selector) matchesURLOrigin(q Query) bool {
	port := s.Port
	if port == 0 {
		port = defaultPort(s.Scheme)
	}
	return q.kind == URL && q.host == s.Host && q.scheme == s.Scheme && q.port == port
}

// exclusionSegments takes the URL parser's once-decoded path. In particular,
// escaped unreserved characters and escaped trailing spaces are already decoded.
func exclusionSegments(path string) []string {
	var segments []string
	for part := range strings.SplitSeq(path, "/") {
		switch strings.TrimRight(part, " ") {
		case "..":
			if len(segments) != 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			if part = strings.TrimRight(part, ". "); part != "" {
				segments = append(segments, part)
			}
		}
	}
	return segments
}

// pathReadings holds the segments of one path as different servers read them:
// as written, with each segment in its Unicode compatibility form, and with the
// form applied to the whole path first, which can make new separators and dots.
type pathReadings [3][]string

func readPath(path string) pathReadings {
	// The decomposed form also lets the comparison ignore the case of letters
	// that have a composed character in one case only.
	written := exclusionSegments(path)
	var folded []string
	for _, part := range written {
		if part = strings.TrimRight(norm.NFKD.String(part), ". "); part != "" {
			folded = append(folded, part)
		}
	}
	return pathReadings{written, folded, exclusionSegments(norm.NFKD.String(path))}
}

// under reports whether the path is prefix or lies below it in any reading.
func (r pathReadings) under(prefix pathReadings) bool {
	for i, path := range r {
		if len(prefix[i]) <= len(path) && slices.EqualFunc(prefix[i], path[:len(prefix[i])], strings.EqualFold) {
			return true
		}
	}
	return false
}

// Match is what a grant says about one query. PartialExclusions are URL
// exclusions that cover part of a host query, or that exclude the queried path
// of the same host under another scheme or port, where the same application
// often answers too. ExclusionsBelow are URL exclusions on the same host
// strictly below the queried path. They do not deny the queried URL itself.
type Match struct {
	Targets           []int
	Excluded          bool
	PartialExclusions []Exclusion
	ExclusionsBelow   []Exclusion
	MixedScript       bool
}

// MatchTarget checks a concrete query, retaining ambiguous URL path spellings
// for exclusion checks only. An ambiguous query can never match a target.
func (g Grant) MatchTarget(input string) (Match, error) {
	q, err := parseTarget(input)
	if err != nil {
		return Match{}, err
	}
	match := g.Match(q)
	if q.pathAlias && !match.Excluded {
		return Match{}, errAmbiguousPath
	}
	return match, nil
}

// Match returns matching target indices. An exclusion always clears all matches.
// A target that this build considers wider than a registrable domain matches
// nothing: the grant may have been signed under another public suffix list.
func (g Grant) Match(q Query) Match {
	result := Match{MixedScript: q.MixedScript}
	path := readPath(q.path)
	for _, exclusion := range g.Exclusions {
		denied := exclusion.Matches(q)
		sameHost := exclusion.Type == URL && exclusion.Host == q.host
		var prefix pathReadings
		var covered bool
		if !denied && sameHost {
			prefix = readPath(exclusion.PathPrefix)
			covered = path.under(prefix)
			denied = covered && exclusion.matchesURLOrigin(q)
		}
		if denied {
			result.Excluded = true
			result.PartialExclusions, result.ExclusionsBelow = nil, nil
			return result
		}
		if !sameHost {
			continue
		}
		switch {
		case q.kind == Domain || covered:
			result.PartialExclusions = append(result.PartialExclusions, exclusion)
		case prefix.under(path):
			result.ExclusionsBelow = append(result.ExclusionsBelow, exclusion)
		}
	}
	if q.pathAlias {
		return result
	}
	for i, target := range g.Targets {
		if target.Matches(q) && !target.widerThanRegistrable() {
			result.Targets = append(result.Targets, i)
		}
	}
	return result
}

// ParseSelector parses convenient CLI spellings for a typed scope selector.
// URL paths denote prefixes. Bare IP literals denote single-address CIDRs.
func ParseSelector(input string) (Selector, error) {
	if len(input) > 8192 || !ValidText(input, 8192, false) || strings.TrimSpace(input) != input {
		return Selector{}, errors.New("invalid scope selector")
	}
	if domain, ok := strings.CutPrefix(input, "domain:"); ok {
		return (Selector{Type: Domain, Domain: domain}).Normalize()
	}
	if raw, ok := strings.CutPrefix(input, "cidr:"); ok {
		return (Selector{Type: CIDR, CIDR: raw}).Normalize()
	}
	if _, err := netip.ParsePrefix(input); err == nil {
		return (Selector{Type: CIDR, CIDR: input}).Normalize()
	}
	if raw, ok := strings.CutPrefix(input, "url:"); ok || strings.Contains(input, "://") {
		if !ok {
			raw = input
		}
		if strings.Contains(raw, "?") {
			return Selector{}, errors.New("URL scope cannot contain a query")
		}
		q, err := parseURL(raw)
		if err != nil {
			return Selector{}, err
		}
		return (Selector{Type: URL, Scheme: q.scheme, Host: q.host, Port: q.port, PathPrefix: q.path}).Normalize()
	}
	if strings.HasPrefix(input, "cloud-account:") || strings.HasPrefix(input, "app:") {
		q, err := ParseTarget(input)
		if err != nil {
			return Selector{}, err
		}
		if q.kind == CloudAccount {
			return (Selector{Type: CloudAccount, Provider: q.namespace, AccountID: q.id}).Normalize()
		}
		return (Selector{Type: App, Store: q.namespace, BundleID: q.id}).Normalize()
	}
	if host, err := normalizeHost(input); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return (Selector{Type: CIDR, CIDR: netip.PrefixFrom(ip, ip.BitLen()).String()}).Normalize()
		}
	}
	return (Selector{Type: Domain, Domain: input}).Normalize()
}
