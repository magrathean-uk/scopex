package pdfcarrier

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
)

func baseBundle(t *testing.T) bundle.Bundle {
	t.Helper()
	wire, _, _ := fixture(t)
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withLists(b bundle.Bundle, targets, exclusions, targetLen, exclusionLen int) bundle.Bundle {
	b.Grant.Targets, b.Grant.Exclusions = nil, nil
	for i := range targets {
		name := fmt.Sprintf("h%03d-", i)
		name += strings.Repeat("a", max(0, targetLen-len(name)-len(".example.test"))) + ".example.test"
		b.Grant.Targets = append(b.Grant.Targets, grant.Target{Selector: grant.Selector{Type: grant.Domain, Domain: name}, Basis: grant.OrgDomain})
	}
	for i := range exclusions {
		name := fmt.Sprintf("x%03d-", i)
		name += strings.Repeat("b", max(0, exclusionLen-len(name)-len(".example.test"))) + ".example.test"
		b.Grant.Exclusions = append(b.Grant.Exclusions, grant.Selector{Type: grant.Domain, Domain: name})
	}
	return b
}

func texts(pages [][]letterLine) []string {
	var out []string
	for _, p := range pages {
		for _, l := range p {
			out = append(out, l.text)
		}
	}
	return out
}

func checkPages(t *testing.T, pages [][]letterLine) {
	t.Helper()
	if len(pages) < 1 || len(pages) > 2 {
		t.Fatalf("%d pages", len(pages))
	}
	for n, page := range pages {
		if len(page) == 0 || len(page) > linesPerPage {
			t.Fatalf("page %d has %d rows", n+1, len(page))
		}
		if page[len(page)-1].heading {
			t.Fatalf("page %d ends with a heading", n+1)
		}
		for _, l := range page {
			if n := utf8.RuneCountInString(l.text); n > lineWidth {
				t.Fatalf("row of %d chars: %q", n, l.text)
			}
		}
		content := string(renderPage(page, n+1, len(pages)))
		if !strings.Contains(content, fmt.Sprintf("%x", summaryNotice)) || !strings.Contains(content, fmt.Sprintf("%x", fmt.Sprintf("Page %d of %d", n+1, len(pages)))) {
			t.Fatalf("page %d lacks the notice or its number", n+1)
		}
		// Lowest body baseline 739-13*49 = 102 pt, above the footer at 39 pt.
		if 739-13*(len(page)-1) < 102 {
			t.Fatalf("page %d runs into the footer", n+1)
		}
	}
}

// closingIntact requires the whole Verification section on one page.
func closingIntact(t *testing.T, pages [][]letterLine) {
	t.Helper()
	for _, page := range pages {
		var all []string
		for _, l := range page {
			all = append(all, l.text)
		}
		joined := strings.Join(strings.Fields(strings.Join(all, " ")), " ")
		has := func(s string) bool { return strings.Contains(joined, s) }
		count := 0
		for _, s := range []string{"Verification", "scopex pdf verify", "Any other status: do not test", "tester-unbound:", "nobody proved it", "Visible text in this letter proves nothing."} {
			if has(s) {
				count++
			}
		}
		if count != 0 && count != 6 {
			t.Fatalf("closing section split across pages (%d of 6 parts):\n%s", count, strings.Join(all, "\n"))
		}
	}
}

// startsBlock reports whether a row can open a page: a heading, a field label
// or the first row of a list entry.
func startsBlock(l letterLine) bool {
	if l.heading {
		return true
	}
	if entry, ok := strings.CutPrefix(l.text, strings.Repeat(" ", entryIndent)); ok {
		return entry != "" && entry[0] != ' '
	}
	for _, label := range []string{"Grant ID", "Organisation", "Domains", "Tester", "Tester key", "Contact", "From (UTC)", "Until (UTC)",
		"Checkpoint", "Activities", "Constraints", "Daily hours", "Notes"} {
		if strings.HasPrefix(l.text, label+"  ") {
			return true
		}
	}
	return false
}

func TestLetterPaginationBlocks(t *testing.T) {
	base := baseBundle(t)
	sawTwo := false
	for targets := 0; targets <= 40; targets++ {
		for _, exclusions := range []int{0, 3, 9, 25} {
			pages := letter(withLists(base, targets, exclusions, 20, 20), "", "")
			checkPages(t, pages)
			closingIntact(t, pages)
			if len(pages) == 2 {
				sawTwo = true
				first := pages[1][0]
				// Page two starts at a block: a heading, a field label or a
				// list entry, not a continuation row.
				if !startsBlock(first) {
					t.Fatalf("page two starts mid-block: %q", first.text)
				}
				if strings.HasPrefix(first.text, "  ") && strings.Contains(first.text, "further") {
					t.Fatalf("page two starts with a lone omission notice: %q", first.text)
				}
			}
		}
	}
	if !sawTwo {
		t.Fatal("never paginated")
	}
}

func TestLetterFiftyTwoRows(t *testing.T) {
	base := baseBundle(t)
	// The issue #4 case: 52 body rows in all. Search synthetic compositions
	// for exactly 52 rows and require a coherent closing section on each.
	found := 0
	for signers := 1; signers <= 12; signers++ {
		for targets := 0; targets <= 20; targets++ {
			for exclusions := 0; exclusions <= 14; exclusions++ {
				for _, length := range []int{20, 100} {
					b := withLists(base, targets, exclusions, length, length)
					b.Keys = nil
					for range signers {
						b.Keys = append(b.Keys, base.Keys[0])
					}
					pages := letter(b, "", "")
					rows := 0
					for _, p := range pages {
						rows += len(p)
					}
					if rows != 52 {
						continue
					}
					found++
					checkPages(t, pages)
					closingIntact(t, pages)
					if len(pages) != 2 {
						t.Fatalf("52 rows on %d pages", len(pages))
					}
					if first := pages[1][0]; len(pages[1]) < 10 || !(first.heading || first.text[0] != ' ' || (strings.HasPrefix(first.text, "  ") && first.text[2] != ' ')) {
						t.Fatalf("incoherent page two (%d rows), starts %q", len(pages[1]), first.text)
					}
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("no 52-row composition found")
	}
}

func TestLetterShortStaysOnePage(t *testing.T) {
	pages := letter(baseBundle(t), "", "")
	checkPages(t, pages)
	if len(pages) != 1 {
		t.Fatalf("%d pages", len(pages))
	}
	if !strings.Contains(string(renderPage(pages[0], 1, 1)), fmt.Sprintf("%x", "Page 1 of 1")) {
		t.Fatal("page number")
	}
}

func TestLetterDensestComposition(t *testing.T) {
	base := baseBundle(t)
	long := strings.Repeat("x", 300)
	hostile := func(b bundle.Bundle) bundle.Bundle {
		b.Grant.OrgDomains = []string{long, long}
		b.Grant.Tester.Name = long
		b.Grant.Contact = long
		for len(b.Grant.Activities) < 8 {
			b.Grant.Activities = append(b.Grant.Activities, b.Grant.Activities[0])
		}
		b.Grant.Constraints.Flags = append(b.Grant.Constraints.Flags, b.Grant.Constraints.Flags...)
		b.Grant.Constraints.BusinessHours = &grant.BusinessHours{Start: "09:00", End: "17:00", Timezone: strings.Repeat("Z", 100)}
		b.Grant.Notes = strings.Repeat(long, 3)
		// A revoked passkey gives the longest signer row and instructions.
		key := b.Keys[0]
		key.Enrolment.Entry.Alg = sig.WebAuthn
		key.Enrolment.Entry.RoleTitle = long[:120]
		key.Revocation = &bundle.EntryProof{Entry: key.Enrolment.Entry}
		key.Revocation.Entry.RevokedAt = key.Enrolment.Entry.AddedAt.Add(time.Hour)
		b.Keys = []bundle.KeyProof{key}
		return b
	}
	server := "https://" + strings.Repeat("s", maxServerURL-len("https://"))
	url := "https://scopex.example.test/" + strings.Repeat("p", maxVerifyURL-len("https://scopex.example.test/"))
	maxRows := 0
	// Sweep entry lengths, so entries wrap to every row count.
	for length := 10; length <= 700; length += 17 {
		for _, k := range []int{0, 1} {
			ex := length
			if k == 1 {
				ex = 10 + (length*7)%600
			}
			b := hostile(withLists(base, 60, 60, length, ex))
			// Many signers, to fill the signers budget.
			for len(b.Keys) < 40 {
				b.Keys = append(b.Keys, b.Keys[0])
			}
			pages := letter(b, server, url)
			checkPages(t, pages)
			closingIntact(t, pages)
			if len(pages) == 2 && len(pages[1]) > maxRows {
				maxRows = len(pages[1])
			}
			joined := strings.Join(texts(pages), "\n")
			if strings.Count(joined, "further") < 1 {
				t.Fatal("expected omission notices")
			}
		}
	}
	t.Logf("fullest second page: %d rows", maxRows)
}

func TestLetterStatesLimitsOfTheCheck(t *testing.T) {
	flat := func(b bundle.Bundle) string {
		return strings.Join(strings.Fields(strings.Join(texts(letter(b, "", "")), " ")), " ")
	}
	base := baseBundle(t)
	fingerprint := sha256.Sum256(base.Grant.Tester.PublicKey)
	plain := flat(base)
	for _, want := range []string{
		"Checkpoint 2026-12-05T12:00:00Z (UTC)", "cannot be confirmed offline", "Ask the issuer for the server address", "24 hours old (see Checkpoint)",
		"Tester key SHA-256 " + base64.StdEncoding.EncodeToString(fingerprint[:]),
		"Notes (free text from the grant) <fixture>",
		"--origin ORIGIN.", "a signer key that is revoked, only idp-member or missing from DNS",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("letter lacks %q", want)
		}
	}
	for _, unwanted := range []string{"--rp-id", "key revoked", "The server named there"} {
		if strings.Contains(plain, unwanted) {
			t.Errorf("letter has %q for an active Ed25519 key", unwanted)
		}
	}

	b := baseBundle(t)
	b.Keys[0].Enrolment.Entry.Alg = sig.WebAuthn
	b.Keys[0].Revocation = &bundle.EntryProof{Entry: b.Keys[0].Enrolment.Entry}
	b.Keys[0].Revocation.Entry.RevokedAt = time.Date(2026, 12, 5, 11, 45, 0, 0, time.UTC)
	b.Grant.Notes = strings.Repeat("call first ", 100)
	b.Grant.Constraints.BusinessHours = &grant.BusinessHours{Start: "09:00", End: "17:00", Timezone: "Europe/London"}
	rows := texts(letter(b, "", ""))
	for i, row := range rows {
		if strings.HasPrefix(row, "Notes ") && (!strings.Contains(rows[i+notesRows-1], "Further detail in the attached bundle.") ||
			strings.HasPrefix(rows[i+notesRows], " ")) {
			t.Errorf("long notes are not cut to %d rows with a marker: %q", notesRows, rows[i:i+notesRows+1])
		}
	}
	changed := flat(b)
	for _, want := range []string{
		"--rp-id ID --allowed-origin ORIGIN", "signer-1 (idp-admin), key revoked 2026-12-05T11:45:00Z, role title as stated by the signer: Security",
		"09:00 to 17:00 every day, including weekends (Europe/London)",
	} {
		if !strings.Contains(changed, want) {
			t.Errorf("letter lacks %q", want)
		}
	}
}

func TestLetterHangingIndent(t *testing.T) {
	b := baseBundle(t)
	b.Grant.Contact = strings.Repeat("word ", 30)
	b = withLists(b, 1, 0, 200, 0)
	rows := texts(letter(b, "", ""))
	var contact, entry []string
	for i, r := range rows {
		if strings.HasPrefix(r, "Contact") {
			contact = rows[i : i+3]
		}
		if strings.HasPrefix(r, "  h000-") {
			entry = rows[i : i+3]
		}
	}
	if len(contact) == 0 || len(entry) == 0 {
		t.Fatal("rows not found")
	}
	for _, r := range contact[1:] {
		if !strings.HasPrefix(r, strings.Repeat(" ", 14)+"word") && !strings.HasPrefix(r, strings.Repeat(" ", 14)+"Further") {
			t.Fatalf("contact continuation: %q", r)
		}
	}
	for _, r := range entry[1:] {
		if !strings.HasPrefix(r, "    a") && !strings.HasPrefix(r, "    ") || strings.HasPrefix(r, "     ") {
			t.Fatalf("entry continuation: %q", r)
		}
	}
	if len(entry[0]) != lineWidth {
		t.Fatalf("unbroken string should fill the row: %d", len(entry[0]))
	}
}

func TestLetterNamesTheServer(t *testing.T) {
	const server = "https://scopex.example.test"
	flat := strings.Join(strings.Fields(strings.Join(texts(letter(baseBundle(t), server, server+"/verify")), " ")), " ")
	for _, want := range []string{"--server-url " + server + ".", "The server named there says whether the grant was revoked", "Verify URL " + server + "/verify"} {
		if !strings.Contains(flat, want) {
			t.Errorf("letter lacks %q", want)
		}
	}
	for _, unwanted := range []string{"names no server", "24 hours"} {
		if strings.Contains(flat, unwanted) {
			t.Errorf("letter with a server has %q", unwanted)
		}
	}
}

func TestSelectorText(t *testing.T) {
	for _, tc := range []struct {
		selector grant.Selector
		want     string
	}{
		{grant.Selector{Type: grant.Domain, Domain: "*.example.test"}, "*.example.test"},
		{grant.Selector{Type: grant.CIDR, CIDR: "2001:db8::/48"}, "2001:db8::/48"},
		{grant.Selector{Type: grant.URL, Scheme: "https", Host: "example.test", PathPrefix: "/"}, "https://example.test/"},
		{grant.Selector{Type: grant.URL, Scheme: "http", Host: "example.test", Port: 8080, PathPrefix: "/api"}, "http://example.test:8080/api"},
		{grant.Selector{Type: grant.URL, Scheme: "https", Host: "2001:db8::1", PathPrefix: "/"}, "https://[2001:db8::1]/"},
		{grant.Selector{Type: grant.URL, Scheme: "https", Host: "2001:db8::1", Port: 8443, PathPrefix: "/a"}, "https://[2001:db8::1]:8443/a"},
		{grant.Selector{Type: grant.URL, Scheme: "https", Host: "example.test", PathPrefix: "/two words/\u00fc"}, "https://example.test/two%20words/%C3%BC"},
		{grant.Selector{Type: grant.CloudAccount, Provider: "aws", AccountID: "123456789012"}, "cloud-account:aws:123456789012"},
		{grant.Selector{Type: grant.App, Store: "apple", BundleID: "test.example.app"}, "app:apple:test.example.app"},
	} {
		normal, err := tc.selector.Normalize()
		if err != nil || normal != tc.selector {
			t.Errorf("%q is not a selector as a grant holds it: %v", tc.want, err)
		}
		if got := selectorText(tc.selector); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestDisplay(t *testing.T) {
	for text, want := range map[string]string{
		"Z\u00fcrich \u20ac":                        "Z\u00fcrich \u20ac",
		"\u0141ukasz Dvo\u0159\u00e1k":              "\u0141ukasz Dvo\u0159\u00e1k",
		"\u0130pek \u015eahin":                      "\u0130pek \u015eahin",
		"\u0395\u03bb\u03ad\u03bd\u03b7":            "\u0395\u03bb\u03ad\u03bd\u03b7",
		"\u0418\u0432\u0430\u043d":                  "\u0418\u0432\u0430\u043d",
		"\u5c71\u7530":                              "U+5C71U+7530",
		"Ann\u200bSmith":                            "AnnU+200BSmith",
		"soft\u00adhyphen":                          "softU+00ADhyphen",
		"\u202egnp.exe":                             "U+202Egnp.exe",
		"line\none\ttab":                            "line one tab",
		"wide\u2003space \U0001f600 combined\u0301": "wideU+2003space U+1F600 combinedU+0301",
	} {
		if got := strings.Join(display(text), ""); got != want {
			t.Errorf("%q is shown as %q, want %q", text, got, want)
		}
	}
}

func TestLetterShowsFortyCharacterNames(t *testing.T) {
	b := baseBundle(t)
	b.Grant.Tester.Name = strings.Repeat("\u5c71", 40)
	b.Grant.Contact = strings.Repeat("\u0416", 40)
	all := strings.Join(texts(letter(b, "", "")), "\n")
	if n := strings.Count(all, "U+5C71"); n != 40 {
		t.Errorf("%d of 40 characters of the tester name are shown", n)
	}
	if !strings.Contains(all, b.Grant.Contact) || strings.Contains(all, "Further detail") {
		t.Errorf("contact or tester name is cut:\n%s", all)
	}
}

func TestWrapKeepsUnicodeTogether(t *testing.T) {
	for pad := 0; pad < 90; pad++ {
		text := strings.Repeat("a", pad) + "中文" + strings.Repeat("b", 20)
		rows := wrapHang("  ", text, 4)
		joined := ""
		for _, r := range rows {
			if len(r) > lineWidth {
				t.Fatalf("row too long: %q", r)
			}
			joined += strings.TrimSpace(r)
		}
		for _, r := range rows {
			if i := strings.LastIndex(r, "U+"); i >= 0 && len(r)-i < 6 {
				t.Fatalf("split representation in %q", r)
			}
			if strings.HasPrefix(strings.TrimLeft(r, " "), "4E2D") || strings.HasPrefix(strings.TrimLeft(r, " "), "6587") {
				t.Fatalf("split representation in %q", r)
			}
		}
		if !strings.Contains(joined, "U+4E2DU+6587") {
			t.Fatalf("lost text: %q", joined)
		}
	}
}

func TestWrapSpacesAndIndentation(t *testing.T) {
	rows := wrapHang("", "  indented "+strings.Repeat("w", 80)+" tail", 0)
	if !strings.HasPrefix(rows[0], "  indented") {
		t.Fatalf("intentional indent trimmed: %q", rows[0])
	}
	for _, r := range rows[1:] {
		if strings.HasPrefix(r, " ") {
			t.Fatalf("soft break kept a leading space: %q", r)
		}
	}
	if rows := wrapHang("", strings.Repeat("z", 200), 0); len(rows) != 3 || len(rows[0]) != lineWidth {
		t.Fatalf("hard break: %d rows", len(rows))
	}
}

func TestLetterNoneAndNotRecorded(t *testing.T) {
	b := withLists(baseBundle(t), 0, 0, 0, 0)
	b.Grant.Contact = " "
	b.Grant.Constraints.Flags = nil
	all := strings.Join(texts(letter(b, "", "")), "\n")
	for _, want := range []string{"Contact       Not recorded", "Constraints   None", "Targets\n  None", "Exclusions\n  None"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "None listed") {
		t.Error("old wording")
	}
}

func TestLetterShortenedURL(t *testing.T) {
	base := baseBundle(t)
	long := "https://scopex.example.test/" + strings.Repeat("p", 400)
	rows := texts(letter(base, "", long))
	var url []string
	for i, r := range rows {
		if strings.HasPrefix(r, "Verify URL") {
			url = rows[i : i+3]
			if i+3 < len(rows) && strings.Contains(rows[i+3], "attached") {
				t.Fatalf("notice after URL: %q", rows[i+3])
			}
		}
	}
	if len(url) != 3 || !strings.HasSuffix(url[2], "... (shortened)") || len(url[2]) > lineWidth {
		t.Fatalf("shortened URL rows: %q", url)
	}
	if strings.Contains(strings.Join(url, ""), "bundle") {
		t.Fatal("URL notice points to the bundle")
	}
	// A URL that fits carries no marker.
	for _, r := range texts(letter(base, "", "https://scopex.example.test/verify")) {
		if strings.Contains(r, "shortened") {
			t.Fatalf("marker on a complete URL: %q", r)
		}
	}
}

func TestLetterOmissionCount(t *testing.T) {
	base := baseBundle(t)
	for _, n := range []int{17, 40, 101} {
		b := withLists(base, n, 0, 20, 20)
		rows := texts(letter(b, "", ""))
		shown, notice := 0, -1
		for _, r := range rows {
			if strings.HasPrefix(r, "  h") {
				shown++
			}
			var k int
			if _, err := fmt.Sscanf(r, "  %d further", &k); err == nil {
				notice = k
			}
		}
		if notice < 0 || shown+notice != n {
			t.Fatalf("%d targets: %d shown, notice says %d", n, shown, notice)
		}
	}
}

// Breaking a row at a space wastes columns. A name of 40 characters stays
// complete wherever its spaces are, even if every other character takes six.
func TestLetterShowsFortyCharacterNamesWithSpaces(t *testing.T) {
	b := baseBundle(t)
	wide := "\u5c71"
	for first := 1; first < 39; first++ {
		for second := first + 2; second < 40; second++ {
			name := []rune(strings.Repeat(wide, 40))
			name[first], name[second] = ' ', ' '
			b.Grant.Tester.Name, b.Grant.Contact = string(name), string(name)
			all := strings.Join(texts(letter(b, "", "")), "\n")
			if n := strings.Count(all, "U+5C71"); n != 2*38 || strings.Contains(all, "Further detail") {
				t.Fatalf("spaces at %d and %d: %d of 76 characters are shown:\n%s", first, second, n, all)
			}
		}
	}
}

func TestLetterDomainsFieldWorkIsBounded(t *testing.T) {
	domains := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("d%05d.example.test", i)
		}
		return out
	}
	b := baseBundle(t)
	field := func(n int) []string {
		b.Grant.OrgDomains = domains(n)
		rows := texts(letter(b, "", ""))
		for i, r := range rows {
			if strings.HasPrefix(r, "Domains ") {
				end := i + 1
				for end < len(rows) && strings.HasPrefix(rows[end], " ") {
					end++
				}
				return rows[i:end]
			}
		}
		t.Fatal("no domains field")
		return nil
	}
	// Short lists and cut lists read as if the whole list had been wrapped.
	for n := 1; n <= 40; n++ {
		want := wrapHang("Domains       ", strings.Join(domains(n), ", "), fieldIndent)
		if len(want) > 3 {
			want = append(want[:2], strings.Repeat(" ", fieldIndent)+"Further detail in the attached bundle.")
		}
		if got := field(n); !slices.Equal(got, want) {
			t.Fatalf("%d domains:\n got %q\nwant %q", n, got, want)
		}
	}
	work := func(n int) uint64 {
		b.Grant.OrgDomains = domains(n)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 10 {
			letter(b, "", "")
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / 10
	}
	small, large := work(100), work(10000)
	t.Logf("bytes allocated per letter: %d with 100 domains, %d with 10000", small, large)
	if large > 2*small {
		t.Errorf("layout work grows with the domain list: %d bytes against %d", large, small)
	}
}
