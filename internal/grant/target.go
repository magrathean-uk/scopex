package grant

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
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
	if input == "" || len(input) > 1024 || !utf8.ValidString(input) {
		return "", false, errors.New("invalid DNS name")
	}
	domain, err = idna.Lookup.ToASCII(input)
	if err != nil {
		return "", false, errors.New("invalid DNS name")
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	labels := strings.Split(domain, ".")
	if len(domain) > 253 || numericLabel.MatchString(labels[len(labels)-1]) {
		return "", false, errors.New("invalid or ambiguous DNS name")
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return "", false, errors.New("invalid DNS label")
		}
		if strings.HasPrefix(label, "xn--") {
			decoded, err := idna.Lookup.ToUnicode(label)
			if err != nil {
				return "", false, errors.New("invalid IDNA label")
			}
			mixed = mixed || mixedLabel(decoded)
		}
	}
	return domain, mixed, nil
}

func mixedLabel(label string) bool {
	var script string
	for _, r := range label {
		for name, table := range unicode.Scripts {
			if name != "Common" && name != "Inherited" && unicode.Is(table, r) {
				if script != "" && script != name {
					return true
				}
				script = name
				break
			}
		}
	}
	return false
}

// NormalizeDomains checks and normalises a bounded, duplicate-free domain list.
func NormalizeDomains(domains []string) ([]string, error) {
	if len(domains) == 0 || len(domains) > MaxTargets {
		return nil, errors.New("invalid number of organisation domains")
	}
	result := make([]string, len(domains))
	seen := make(map[string]bool, len(domains))
	for i, input := range domains {
		name, _, err := NormalizeDomain(input)
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, errors.New("duplicate organisation domain")
		}
		result[i] = name
		seen[name] = true
	}
	return result, nil
}

// Normalize returns the unique wire spelling of a selector.
func (s Selector) Normalize() (Selector, error) {
	r := Selector{Type: s.Type}
	fields := Selector{Type: s.Type}
	switch s.Type {
	case Domain:
		fields.Domain = s.Domain
		host := strings.TrimPrefix(s.Domain, "*.")
		normal, _, err := NormalizeDomain(host)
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
			return Selector{}, errors.New("invalid URL scheme")
		}
		host, _, err := normalizeHost(s.Host)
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
			return Selector{}, errors.New("invalid URL path prefix")
		}
		if r.PathPrefix != "/" {
			r.PathPrefix = strings.TrimSuffix(r.PathPrefix, "/")
		}
	case CIDR:
		fields.CIDR = s.CIDR
		prefix, err := netip.ParsePrefix(s.CIDR)
		if err != nil {
			return Selector{}, errors.New("invalid CIDR")
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return Selector{}, errors.New("ambiguous IPv4-mapped CIDR")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		r.CIDR = prefix.Masked().String()
	case CloudAccount:
		fields.Provider, fields.AccountID = s.Provider, s.AccountID
		if !opaquePart.MatchString(s.Provider) || !opaquePart.MatchString(s.AccountID) {
			return Selector{}, errors.New("invalid cloud account")
		}
		r.Provider, r.AccountID = strings.ToLower(s.Provider), s.AccountID
	case App:
		fields.Store, fields.BundleID = s.Store, s.BundleID
		if !opaquePart.MatchString(s.Store) || !opaquePart.MatchString(s.BundleID) {
			return Selector{}, errors.New("invalid app")
		}
		r.Store, r.BundleID = strings.ToLower(s.Store), s.BundleID
	default:
		return Selector{}, errors.New("unknown target type")
	}
	if s != fields {
		return Selector{}, errors.New("fields do not match target type")
	}
	return r, nil
}

func normalizeHost(input string) (string, bool, error) {
	s := input
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), false, nil
	}
	return NormalizeDomain(input)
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

// validateTargetBreadth limits positive scope. Exclusions can cover wider ranges.
func (s Selector) validateTargetBreadth() error {
	switch s.Type {
	case Domain:
		if !hasRegistrableDomain(strings.TrimPrefix(s.Domain, "*.")) {
			return errors.New("target domain has no registrable domain")
		}
	case URL:
		if _, err := netip.ParseAddr(s.Host); err != nil && !hasRegistrableDomain(s.Host) {
			return errors.New("target URL host has no registrable domain")
		}
	case CIDR:
		// Normalize has already converted IPv4-mapped CIDRs to native IPv4.
		prefix := netip.MustParsePrefix(s.CIDR)
		minimum := 48
		if prefix.Addr().Is4() {
			minimum = 16
		}
		if prefix.Bits() < minimum {
			return errors.New("target CIDR is wider than the permitted prefix")
		}
	}
	return nil
}

func hasRegistrableDomain(host string) bool {
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

// Basis classifies the selector against verified organisation domains.
func (s Selector) Basis(domains []string) Basis {
	host := s.Host
	switch s.Type {
	case Domain:
		host = strings.TrimPrefix(s.Domain, "*.")
	case URL:
		if _, err := netip.ParseAddr(host); err == nil {
			return Asserted
		}
	default:
		return Asserted
	}
	for _, domain := range domains {
		if (host == domain || strings.HasSuffix(host, "."+domain)) && hasRegistrableDomain(domain) {
			return OrgDomain
		}
	}
	return Asserted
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
	host, mixed, err := normalizeHost(input)
	if err != nil {
		return Query{}, err
	}
	ip, _ := netip.ParseAddr(host)
	return Query{kind: Domain, host: host, ip: ip, MixedScript: mixed}, nil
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
	host, mixed, err := normalizeHost(u.Hostname())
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
		path: path, pathAlias: !validPath(path) || spacedDotSegment(path), MixedScript: mixed}, nil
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

func (s Selector) excludes(q Query, path []string) bool {
	if s.Matches(q) {
		return true
	}
	if s.Type != URL || !s.matchesURLOrigin(q) {
		return false
	}
	prefix := exclusionSegments(s.PathPrefix)
	return len(prefix) <= len(path) && slices.EqualFunc(prefix, path[:len(prefix)], strings.EqualFold)
}

type Match struct {
	Targets           []int
	Excluded          bool
	PartialExclusions []Exclusion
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
func (g Grant) Match(q Query) Match {
	result := Match{MixedScript: q.MixedScript}
	path := exclusionSegments(q.path)
	for _, exclusion := range g.Exclusions {
		if exclusion.excludes(q, path) {
			result.Excluded = true
			result.PartialExclusions = nil
			return result
		}
		if exclusion.Type == URL && q.kind == Domain && exclusion.Host == q.host {
			result.PartialExclusions = append(result.PartialExclusions, exclusion)
		}
	}
	if q.pathAlias {
		return result
	}
	for i, target := range g.Targets {
		if target.Matches(q) {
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
	if host, _, err := normalizeHost(input); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return (Selector{Type: CIDR, CIDR: netip.PrefixFrom(ip, ip.BitLen()).String()}).Normalize()
		}
	}
	return (Selector{Type: Domain, Domain: input}).Normalize()
}
