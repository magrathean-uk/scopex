package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const descExpectDigest = "Grant `digest` that the file must have, in hex or padded base64, as grant show prints it. Default: no comparison."

// loadExpected reads a grant and refuses it if its digest is not the expected
// one. An empty expectation is no expectation.
func loadExpected(f *flag.FlagSet, path, expect string) (grant.Grant, canon.Digest, error) {
	g, err := loadGrant(path)
	if err != nil {
		return g, canon.Digest{}, err
	}
	digest, err := g.Digest()
	if err != nil || expect == "" {
		return g, digest, err
	}
	want, err := parseDigest(expect)
	if err != nil {
		return g, digest, flagError(f, "expect-digest", "is not a SHA-256 digest in hex or padded base64")
	}
	if want != digest {
		return g, digest, errors.New("the grant file has another digest than -expect-digest; it is not the grant you expect")
	}
	return g, digest, nil
}

func parseDigest(text string) (canon.Digest, error) {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != len(canon.Digest{}) {
		raw, err = decodeKey([]byte(text), len(canon.Digest{}))
	}
	if err != nil {
		return canon.Digest{}, errors.New("invalid digest")
	}
	return canon.Digest(raw), nil
}

// shown makes text safe to print: a character that would be invisible, or
// would move or reorder the rest of the line, appears as its code point.
func shown(text string) string {
	var b strings.Builder
	for _, r := range text {
		if unicode.IsControl(r) || grant.Disguised(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func scopeText(s grant.Selector) string {
	switch s.Type {
	case grant.Domain:
		return shown(s.Domain)
	case grant.CIDR:
		return shown(s.CIDR)
	case grant.URL:
		host := s.Host
		if s.Port != 0 {
			host = net.JoinHostPort(host, strconv.Itoa(int(s.Port)))
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return shown((&url.URL{Scheme: s.Scheme, Host: host, Path: s.PathPrefix}).String())
	case grant.CloudAccount:
		return shown("cloud-account:" + s.Provider + ":" + s.AccountID)
	case grant.App:
		return shown("app:" + s.Store + ":" + s.BundleID)
	}
	return "unknown type"
}

// grantSummary lists every fact of a grant that a signer has to check, one per
// line, and ends with a line break.
func grantSummary(g grant.Grant, digest canon.Digest) string {
	var b strings.Builder
	line := func(label, text string) { fmt.Fprintf(&b, "  %-18s %s\n", label, text) }
	line("grant ID:", shown(g.GrantID))
	line("grant digest:", hex.EncodeToString(digest[:]))
	line("", base64.StdEncoding.EncodeToString(digest[:]))
	line("organisation:", shown(g.OrgID))
	line("its domains:", shown(strings.Join(g.OrgDomains, ", ")))
	if g.LogOrigin != "" {
		line("log origin:", shown(g.LogOrigin))
	} else {
		line("log origin:", "not named (grant version 1)")
	}
	line("starts:", g.NotBefore.Format(time.RFC3339Nano))
	line("ends:", g.NotAfter.Format(time.RFC3339Nano))
	line("issued at:", g.IssuedAt.Format(time.RFC3339Nano))
	line("activities:", shown(joinWords(g.Activities)))
	flags := "none"
	if len(g.Constraints.Flags) != 0 {
		flags = shown(joinWords(g.Constraints.Flags))
	}
	line("constraints:", flags)
	if hours := g.Constraints.BusinessHours; hours != nil {
		line("daily hours:", shown(hours.Start+" to "+hours.End+" "+hours.Timezone)+", every day, weekends included")
	}
	tester := canon.Sum(g.Tester.PublicKey)
	line("tester key:", "SHA-256 "+base64.StdEncoding.EncodeToString(tester[:]))
	fmt.Fprintf(&b, "  targets (%d), URL paths are unchecked text:\n", len(g.Targets))
	for _, target := range g.Targets {
		note := "org-domain"
		if target.Basis != grant.OrgDomain {
			note = "asserted: not under a domain of the organisation"
		}
		fmt.Fprintf(&b, "    %s  (%s)\n", scopeText(target.Selector), note)
	}
	fmt.Fprintf(&b, "  exclusions (%d):\n", len(g.Exclusions))
	for _, exclusion := range g.Exclusions {
		fmt.Fprintf(&b, "    %s\n", scopeText(exclusion))
	}
	b.WriteString("  Written by the tester or the drafter. Nobody checked it:\n")
	line("  tester name:", strconv.Quote(shown(g.Tester.Name)))
	line("  contact:", strconv.Quote(shown(g.Contact)))
	line("  notes:", strconv.Quote(shown(g.Notes)))
	return b.String()
}

// grantView is grant show --json. It keeps the unchecked text apart, as a
// verdict does.
type grantView struct {
	V           int                  `json:"v"`
	GrantID     string               `json:"grant_id"`
	Digest      canon.Digest         `json:"grant_digest"`
	DigestHex   string               `json:"grant_digest_hex"`
	LogOrigin   string               `json:"log_origin,omitempty"`
	OrgID       string               `json:"org_id"`
	OrgDomains  []string             `json:"org_domains"`
	TesterKey   canon.Digest         `json:"tester_key_fingerprint"`
	Targets     []grant.Target       `json:"targets"`
	Exclusions  []grant.Exclusion    `json:"exclusions"`
	NotBefore   time.Time            `json:"not_before"`
	NotAfter    time.Time            `json:"not_after"`
	IssuedAt    time.Time            `json:"issued_at"`
	Activities  []grant.Activity     `json:"activities"`
	Constraints grant.Constraints    `json:"constraints"`
	Untrusted   verify.UntrustedText `json:"untrusted_text"`
}

func (c *command) grantShow(_ context.Context, args []string) (int, error) {
	f := flags("grant show")
	grantPath := f.String("grant", "", descGrantFile)
	expect := f.String("expect-digest", "", descExpectDigest)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "grant"); err != nil {
		return 2, err
	}
	g, digest, err := loadExpected(f, *grantPath, *expect)
	if err != nil {
		return 2, err
	}
	if err := g.CheckIssuable(); err != nil {
		fmt.Fprintf(c.err, "note: this grant cannot be signed or issued by this version: %v\n", err)
	}
	c.warnEnded(g)
	view := grantView{V: g.V, GrantID: g.GrantID, Digest: digest, DigestHex: hex.EncodeToString(digest[:]),
		LogOrigin: g.LogOrigin, OrgID: g.OrgID, OrgDomains: g.OrgDomains, TesterKey: canon.Sum(g.Tester.PublicKey),
		Targets: g.Targets, Exclusions: g.Exclusions, NotBefore: g.NotBefore, NotAfter: g.NotAfter, IssuedAt: g.IssuedAt,
		Activities: g.Activities, Constraints: g.Constraints,
		Untrusted: verify.UntrustedText{TesterName: g.Tester.Name, Contact: g.Contact, Notes: g.Notes}}
	return 0, c.output(view, strings.TrimSuffix(grantSummary(g, digest), "\n"))
}
