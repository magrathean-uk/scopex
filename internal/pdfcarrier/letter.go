package pdfcarrier

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	lineWidth = 84
	// Body baselines run from 739 to 102 pt in 13 pt steps: 50 rows. The
	// first baseline, 752 pt, carries the summary notice on every page.
	linesPerPage = 50
	// fieldIndent is the value column of a field: continuation rows start
	// under the value. Entry rows start at two spaces and continue at four.
	fieldIndent = 14
	entryIndent = 2
	entryHang   = 4

	summaryNotice = "Summary only. The attached " + AttachmentName + " is the complete record."
	notRecorded   = "Not recorded"
	shortenedMark = " ... (shortened)"
)

type letterLine struct {
	text    string
	heading bool
}

// block is a unit of pagination: it is never split across pages.
type block []letterLine

// Page budget for the densest letter. Rows per page: 50, so 100 in all.
//
//	fields at their maxima, in the order printed:
//	1+2+3+4+1+4+1+1+1+3+2+3+10 = 36
//	lists: each is a heading plus at most its budget (omission notice
//	included): signers 1+12, targets 1+14, exclusions 1+12
//	Verification section: heading 1 + paragraphs at most 18 (with a passkey
//	signer and a server URL of maxServerURL characters) + URL at most 3 (190
//	characters at 70 per row) = 22
//
// Fields and signers take at most 36 + 13 = 49 rows, so they always fit on
// page one and no page break comes before the targets. Page two then holds at
// most targets, exclusions and the Verification section: 15 + 13 + 22 = 50
// rows. Raising a limit is safe while both sums stay within 50.
const (
	// personRows shows a name of 40 characters in full, even if each of them
	// takes the six columns of U+XXXX. A field that would not fit with breaks
	// at spaces is broken anywhere instead, so that spaces cost no room.
	personRows       = 4
	notesRows        = 10
	domainRows       = 3
	signersBudget    = 12
	targetsBudget    = 14
	exclusionsBudget = 12
)

// letter lays out the visible text. The two addresses are optional: the server
// that answers revocation queries, and the page to check the letter on.
func letter(b bundle.Bundle, serverURL, verifyURL string) [][]letterLine {
	g := b.Grant
	var blocks []block
	// show cuts a field to maxRows. With fill set, a field that is too long
	// first gives up its breaks at spaces.
	show := func(label, text string, maxRows int, fill bool) {
		if strings.TrimSpace(text) == "" {
			text = notRecorded
		}
		rows := wrapHang(label, text, fieldIndent)
		if fill && len(rows) > maxRows {
			rows = wrap(label, text, fieldIndent, false)
		}
		if len(rows) > maxRows {
			rows = append(rows[:maxRows-1], strings.Repeat(" ", fieldIndent)+"Further detail in the attached bundle.")
		}
		blocks = append(blocks, textBlock(rows))
	}
	field := func(label, text string, maxRows int) { show(label, text, maxRows, false) }
	person := func(label, text string) { show(label, text, personRows, true) }
	// list shows entries within budget rows (omission notice included). Items
	// are built and wrapped one at a time, so entries after the budget is
	// exhausted are only counted.
	list := func(label string, n int, item func(int) string, budget int) {
		heading := block{{text: label, heading: true}}
		if n == 0 {
			blocks = append(blocks, append(heading, letterLine{text: "  None"}))
			return
		}
		var entries []block
		used := 0
		for i := range n {
			rows := wrapHang(strings.Repeat(" ", entryIndent), item(i), entryHang)
			remaining := budget - used - len(rows)
			// Reserve one row for an omission notice if entries remain.
			if remaining < 0 || (remaining == 0 && i+1 < n) {
				noun := "entries"
				if n-i == 1 {
					noun = "entry"
				}
				notice := letterLine{text: fmt.Sprintf("  %d further %s in the attached bundle.", n-i, noun)}
				if len(entries) == 0 {
					entries = append(entries, block{notice})
				} else {
					// Keep the notice with the last entry shown.
					entries[len(entries)-1] = append(entries[len(entries)-1], notice)
				}
				break
			}
			entries = append(entries, textBlock(rows))
			used += len(rows)
		}
		// A heading never stands without its first entry.
		blocks = append(blocks, append(heading, entries[0]...))
		blocks = append(blocks, entries[1:]...)
	}

	org := strings.TrimSpace(g.OrgID)
	if org == "" {
		org = notRecorded
	}
	if level := string(b.Organisation.Entry.Level); level != "" {
		org += " (" + level + ")"
	}
	noneIfEmpty := func(items []string) string {
		if len(items) == 0 {
			return "None"
		}
		return strings.Join(items, ", ")
	}
	field("Grant ID      ", g.GrantID, 1)
	field("Organisation  ", org, 2)
	field("Domains       ", noneIfEmpty(leading(g.OrgDomains, domainRows*lineWidth)), domainRows)
	person("Tester        ", g.Tester.Name)
	testerKey := canon.Sum(g.Tester.PublicKey)
	field("Tester key    ", "SHA-256 "+base64.StdEncoding.EncodeToString(testerKey[:]), 1)
	person("Contact       ", g.Contact)
	field("From (UTC)    ", g.NotBefore.Format(time.RFC3339Nano)+" inclusive", 1)
	field("Until (UTC)   ", g.NotAfter.Format(time.RFC3339Nano)+" exclusive", 1)
	checkpointTime := ""
	if head, err := tlog.ReadCheckpoint([]byte(b.Checkpoint)); err == nil {
		checkpointTime = head.Time.Format(time.RFC3339Nano) + " (UTC)"
	}
	field("Checkpoint    ", checkpointTime, 1)
	field("Activities    ", noneIfEmpty(asStrings(g.Activities)), 3)
	field("Constraints   ", noneIfEmpty(asStrings(g.Constraints.Flags)), 2)
	if hours := g.Constraints.BusinessHours; hours != nil {
		or := func(s string) string {
			if strings.TrimSpace(s) == "" {
				return notRecorded
			}
			return s
		}
		field("Daily hours   ", or(hours.Start)+" to "+or(hours.End)+" every day, including weekends ("+or(hours.Timezone)+")", 3)
	}
	notes := "None"
	if strings.TrimSpace(g.Notes) != "" {
		notes = "(free text from the grant) " + g.Notes
	}
	field("Notes         ", notes, notesRows)

	list("Signers and assurance", len(b.Keys), func(i int) string {
		e := b.Keys[i].Enrolment.Entry
		role := "role title: " + notRecorded
		if e.RoleTitle != "" {
			role = "role title as stated by the signer: " + e.RoleTitle
		}
		status := ""
		if revocation := b.Keys[i].Revocation; revocation != nil {
			status = "key revoked " + revocation.Entry.RevokedAt.Format(time.RFC3339Nano) + ", "
		}
		return e.KeyID + " (" + string(e.Assurance) + "), " + status + role
	}, signersBudget)
	list("Targets", len(g.Targets), func(i int) string {
		t := g.Targets[i]
		return selectorText(t.Selector) + " [basis: " + basisText(t, b.Organisation.Entry.Domains) + "]"
	}, targetsBudget)
	list("Exclusions", len(g.Exclusions), func(i int) string { return selectorText(g.Exclusions[i]) }, exclusionsBudget)

	// The closing section stays whole: heading, paragraphs and the URL.
	section := block{{text: "Verification", heading: true}}
	passkey := slices.ContainsFunc(b.Keys, func(k bundle.KeyProof) bool { return k.Enrolment.Entry.Alg == sig.WebAuthn })
	for _, text := range verifyInstructions(passkey, serverURL) {
		section = append(section, textBlock(wrapHang("", text, 0))...)
	}
	if verifyURL != "" {
		section = append(section, textBlock(urlRows("Verify URL    ", verifyURL, 3))...)
	}
	return paginate(blocks, section)
}

// leading returns the first items, up to the one that takes their text past
// limit characters. With the limit set to more than a field can show, the
// field reads the same as with all items.
func leading(items []string, limit int) []string {
	size := 0
	for i, item := range items {
		size += utf8.RuneCountInString(item)
		if size > limit {
			return items[:i+1]
		}
	}
	return items
}

func textBlock(rows []string) block {
	b := make(block, 0, len(rows))
	for _, row := range rows {
		b = append(b, letterLine{text: row})
	}
	return b
}

// urlRows wraps the URL. A URL too long for maxRows ends in an explicit
// marker. The URL is supplied separately, so no row says where the rest is.
func urlRows(label, text string, maxRows int) []string {
	rows := wrapHang(label, text, fieldIndent)
	if len(rows) <= maxRows {
		return rows
	}
	last := rows[maxRows-1]
	if keep := lineWidth - len(shortenedMark); len(last) > keep {
		last = last[:keep]
	}
	// Do not leave half of a U+XXXX representation before the marker.
	if p := strings.LastIndex(last, "U+"); p >= 0 && p > len(last)-9 && isHex(last[p+2:]) {
		last = last[:p]
	}
	rows = append(rows[:maxRows-1], strings.TrimRight(last, " ")+shortenedMark)
	return rows
}

func isHex(s string) bool {
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// paginate fills pages with whole blocks. The closing section moves to the
// next page as a whole when it does not fit; it is only split if it cannot
// fit on a page of its own.
func paginate(blocks []block, section block) [][]letterLine {
	var pages [][]letterLine
	var page []letterLine
	flush := func() {
		pages = append(pages, page)
		page = nil
	}
	place := func(b block) {
		if len(page)+len(b) > linesPerPage && len(page) > 0 {
			flush()
		}
		page = append(page, b...)
	}
	for _, b := range blocks {
		place(b)
	}
	if len(page)+len(section) > linesPerPage && len(section) <= linesPerPage {
		flush()
	}
	place(section)
	flush()
	return pages
}

// verifyInstructions is fixed text, wrapped as paragraphs; it states the
// decision rule and what the non-valid statuses of the verdict mean. The last
// paragraph is the closing qualification. A passkey signature needs the
// relying party settings too. Without a server nothing can show a revocation,
// so the letter says that it cannot be confirmed as it stands.
func verifyInstructions(passkey bool, serverURL string) []string {
	options := ""
	revocation := "This letter names no server, so it cannot be confirmed offline: a revocation goes unnoticed and the result is valid-with-warnings (revocation_unchecked) at best. Ask the issuer for the server address and add --server-url ADDRESS. Without it the check also fails once the checkpoint is 24 hours old (see Checkpoint)."
	if serverURL != "" {
		options = " --server-url " + serverURL
		revocation = "The server named there says whether the grant was revoked. The log key signs its answer, so a false one is not accepted."
	}
	if passkey {
		options += " --rp-id ID --allowed-origin ORIGIN (the site used for the passkeys)"
	}
	return []string{
		"Verify the attached " + AttachmentName + " with a trusted log key: scopex pdf verify FILE --target TARGET --activity ACTIVITY --log-public-key KEYFILE --origin ORIGIN" + options + ".",
		revocation,
		"Test only when the status is valid for the exact target and activity. Any other status: do not test.",
		"valid-with-warnings: authentic, but a warning applies (asserted target, revocation not checked or not verified, a signer key that is revoked, only idp-member or missing from DNS). target-partially-excluded: the host has excluded URLs or ports. activity-not-authorised: activity not listed or forbidden by a constraint. tester-unbound: the presenter did not prove the tester key.",
		"Basis org-domain: under a logged organisation domain. Basis asserted: the organisation claimed the asset and nobody proved it.",
		"Visible text in this letter proves nothing.",
	}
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

// display splits s into units of one character each. A character that the
// letter's fonts lack, or that a reader could not see, becomes one unit
// "U+XXXX", so it is never dropped, hidden or split.
func display(s string) []string {
	units := make([]string, 0, len(s))
	for _, r := range s {
		_, western := charmap.Windows1252.EncodeRune(r)
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			units = append(units, " ")
		case unicode.IsControl(r) || grant.Disguised(r) || (!western && (!unicode.IsPrint(r) || glyph(r) == 0)):
			units = append(units, fmt.Sprintf("U+%04X", r))
		default:
			units = append(units, string(r))
		}
	}
	return units
}

// wrapHang wraps text after prefix. Continuation rows start with hang spaces.
// The rows are for reading only: the attachment keeps the original text and
// remains the source of truth.
// Rows break at spaces where possible, else inside an unbroken string, never
// inside a U+XXXX unit. Spaces are dropped only at a soft break.
func wrapHang(prefix, text string, hang int) []string {
	return wrap(prefix, text, hang, true)
}

// wrap is wrapHang. With atSpaces unset, each row is filled to its end.
func wrap(prefix, text string, hang int, atSpaces bool) []string {
	units := display(text)
	var rows []string
	lead := prefix
	for start := 0; ; {
		width := lineWidth - len(lead)
		end, size := start, 0
		for end < len(units) && size+utf8.RuneCountInString(units[end]) <= width {
			size += utf8.RuneCountInString(units[end])
			end++
		}
		if end == len(units) {
			return append(rows, lead+strings.Join(units[start:end], ""))
		}
		next := end
		if atSpaces && units[end] != " " {
			for i := end - 1; i > start; i-- {
				if units[i] == " " {
					end, next = i, i
					break
				}
			}
		}
		if units[next] == " " {
			for next < len(units) && units[next] == " " {
				next++
			}
		}
		if end == start { // not reached: units are far narrower than a row
			end, next = start+1, start+1
		}
		rows = append(rows, lead+strings.Join(units[start:end], ""))
		start, lead = next, strings.Repeat(" ", hang)
	}
}

func renderPage(lines []letterLine, number, total int) []byte {
	var out bytes.Buffer
	// Hex strings keep every user-controlled byte outside the PDF operator syntax.
	writeText := func(s string, y, size int, font string) {
		fmt.Fprintf(&out, "BT /%s %d Tf 1 0 0 1 43 %d Tm", font, size, y)
		current := font
		for _, run := range textRuns(s) {
			next := font
			if run.embedded {
				next = "Unicode"
			}
			if next != current {
				fmt.Fprintf(&out, " /%s %d Tf", next, size)
				current = next
			}
			fmt.Fprintf(&out, " <%x> Tj", run.codes)
		}
		fmt.Fprintln(&out, " ET")
	}
	// Use a literal string for the fixed title, separate from all grant data.
	fmt.Fprintln(&out, "BT /Heading 19 Tf 1 0 0 1 43 789 Tm (Scopex authorisation letter) Tj ET")
	fmt.Fprintln(&out, "0.5 w 43 773 m 552 773 l S")
	writeText(summaryNotice, 752, 10, "Body")
	for i, line := range lines {
		y := 739 - i*13
		if line.heading {
			writeText(line.text, y, 11, "Heading")
		} else {
			writeText(line.text, y, 10, "Body")
		}
	}
	writeText(fmt.Sprintf("Page %d of %d", number, total), 39, 9, "Body")
	return out.Bytes()
}
