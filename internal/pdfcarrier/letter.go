package pdfcarrier

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/encoding/charmap"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/grant"
)

const (
	lineWidth    = 84
	linesPerPage = 51
)

type letterLine struct {
	text    string
	heading bool
}

func letter(b bundle.Bundle, verifyURL string) [][]letterLine {
	g := b.Grant
	var lines []letterLine
	field := func(label, text string, maxLines int) {
		wrapped := wrap(label + text)
		if len(wrapped) > maxLines {
			wrapped = append(wrapped[:maxLines-1], "  Further detail in the attached bundle.")
		}
		for _, line := range wrapped {
			lines = append(lines, letterLine{text: line})
		}
	}
	list := func(label string, items []string, budget int) {
		lines = append(lines, letterLine{text: label, heading: true})
		if len(items) == 0 {
			lines = append(lines, letterLine{text: "  None"})
		}
		for i, item := range items {
			wrapped := wrap("  " + item)
			// Reserve one line for an omission notice if entries remain.
			remaining := budget - len(wrapped)
			if remaining < 0 || (remaining == 0 && i+1 < len(items)) {
				lines = append(lines, letterLine{text: fmt.Sprintf("  %d further entries in the attached bundle.", len(items)-i)})
				break
			}
			for _, line := range wrapped {
				lines = append(lines, letterLine{text: line})
			}
			budget = remaining
		}
	}

	field("Grant ID      ", g.GrantID, 1)
	field("Organisation  ", fmt.Sprintf("%s (%s)", g.OrgID, b.Organisation.Entry.Level), 2)
	field("Domains       ", strings.Join(g.OrgDomains, ", "), 3)
	field("Tester        ", g.Tester.Name, 3)
	field("Contact       ", g.Contact, 3)
	field("From (UTC)    ", g.NotBefore.Format(time.RFC3339Nano)+" inclusive", 1)
	field("Until (UTC)   ", g.NotAfter.Format(time.RFC3339Nano)+" exclusive", 1)
	field("Activities    ", strings.Join(asStrings(g.Activities), ", "), 3)
	constraints := strings.Join(asStrings(g.Constraints.Flags), ", ")
	if constraints == "" {
		constraints = "None listed"
	}
	field("Constraints   ", constraints, 2)
	if hours := g.Constraints.BusinessHours; hours != nil {
		field("Daily hours   ", hours.Start+" to "+hours.End+" ("+hours.Timezone+")", 3)
	}

	signers := make([]string, 0, len(b.Keys))
	for _, key := range b.Keys {
		e := key.Enrolment.Entry
		role := e.RoleTitle
		if role == "" {
			role = "role title not recorded"
		}
		signers = append(signers, e.KeyID+" ("+string(e.Assurance)+"), "+role)
	}
	list("Signers and assurance", signers, 14)
	targets := make([]string, 0, len(g.Targets))
	for _, t := range g.Targets {
		targets = append(targets, selectorText(t.Selector)+" [basis: "+basisText(t, b.Organisation.Entry.Domains)+"]")
	}
	list("Targets", targets, 22)
	exclusions := make([]string, 0, len(g.Exclusions))
	for _, e := range g.Exclusions {
		exclusions = append(exclusions, selectorText(e))
	}
	list("Exclusions", exclusions, 18)
	lines = append(lines, letterLine{text: "Verification", heading: true})
	for _, text := range verifyInstructions {
		for _, line := range wrap(text) {
			lines = append(lines, letterLine{text: line})
		}
	}
	if verifyURL != "" {
		field("Verification URL: ", verifyURL, 3)
	}

	if len(lines) <= linesPerPage {
		return [][]letterLine{lines}
	}
	breakAt := linesPerPage
	if lines[breakAt-1].heading {
		breakAt--
	}
	return [][]letterLine{lines[:breakAt], lines[breakAt:]}
}

// verifyInstructions is fixed text; it states the decision rule and what the
// non-valid statuses of verdict v3 mean.
var verifyInstructions = []string{
	"Verify the attached scopex-bundle.json with a trusted log key: scopex pdf verify FILE --target TARGET --activity ACTIVITY --log-public-key KEY --origin ORIGIN.",
	"Test only when the status is valid for the exact target and activity. Any other status: do not test.",
	"valid-with-warnings: authentic, but a warning applies (asserted target, unverified revocation or identity).",
	"target-partially-excluded: the host has excluded URLs or ports. activity-not-authorised: activity not",
	"listed or forbidden by a constraint. tester-unbound: the presenter did not prove the tester key.",
	"Basis org-domain: under a logged organisation domain. Basis asserted: the organisation claimed the asset",
	"and nobody proved it. Visible text in this letter proves nothing.",
}

// basisText reports the basis a verifier applies: a target outside the logged
// organisation domains is asserted whatever the grant labels it.
func basisText(t grant.Target, domains []string) string {
	if t.Basis == grant.Asserted || t.Selector.Basis(domains) == grant.Asserted {
		return string(grant.Asserted) + ", claimed not proven"
	}
	return string(grant.OrgDomain)
}

func asStrings[T ~string](items []T) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, string(item))
	}
	return out
}

func selectorText(s grant.Selector) string {
	switch s.Type {
	case grant.Domain:
		return s.Domain
	case grant.URL:
		host := s.Host
		if s.Port != 0 {
			host = net.JoinHostPort(host, strconv.Itoa(int(s.Port)))
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		u := url.URL{Scheme: s.Scheme, Host: host, Path: s.PathPrefix}
		return u.String()
	case grant.CIDR:
		return s.CIDR
	case grant.CloudAccount:
		return "cloud-account:" + s.Provider + ":" + s.AccountID
	case grant.App:
		return "app:" + s.Store + ":" + s.BundleID
	}
	return ""
}

// WinAnsi covers the built-in fonts. Display other code points explicitly;
// the attachment keeps all original Unicode and remains the source of truth.
func wrap(s string) []string {
	var display strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			display.WriteByte(' ')
		default:
			if b, ok := charmap.Windows1252.EncodeRune(r); ok {
				display.WriteByte(b)
			} else {
				fmt.Fprintf(&display, "U+%04X", r)
			}
		}
	}
	text := display.String()
	var result []string
	for len(text) > lineWidth {
		end := lineWidth
		if sep := strings.LastIndexByte(text[:end], ' '); sep > end/2 {
			end = sep
		}
		result = append(result, text[:end])
		text = strings.TrimLeft(text[end:], " ")
	}
	return append(result, text)
}

func renderPage(lines []letterLine, number, total int) []byte {
	var out bytes.Buffer
	// Hex strings keep every user-controlled byte outside the PDF operator syntax.
	writeText := func(s string, y, size int, font string) {
		fmt.Fprintf(&out, "BT /%s %d Tf 1 0 0 1 43 %d Tm <%x> Tj ET\n", font, size, y, s)
	}
	// Use a literal string for the fixed title, separate from all grant data.
	fmt.Fprintln(&out, "BT /Heading 19 Tf 1 0 0 1 43 789 Tm (Scopex authorisation letter) Tj ET")
	fmt.Fprintln(&out, "0.5 w 43 773 m 552 773 l S")
	for i, line := range lines {
		y := 752 - i*13
		if line.heading {
			writeText(line.text, y, 11, "Heading")
		} else {
			writeText(line.text, y, 10, "Body")
		}
	}
	writeText(fmt.Sprintf("Page %d of %d", number, total), 39, 9, "Body")
	return out.Bytes()
}
