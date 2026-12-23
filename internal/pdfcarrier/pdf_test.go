package pdfcarrier

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"golang.org/x/image/font"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func fixture(t *testing.T) ([]byte, []byte, verify.Policy) {
	t.Helper()
	wire, err := os.ReadFile("../../testdata/golden/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	const origin = "log.example.test/scopex"
	_, trust, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), origin)
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := Build(t.Context(), wire, "")
	if err != nil {
		t.Fatal(err)
	}
	return wire, pdf, verify.Policy{LogOrigin: origin, LogVerifierKey: trust}
}

func TestLetterRoundTrip(t *testing.T) {
	wire, pdf, _ := fixture(t)
	got, err := Extract(t.Context(), pdf)
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("attachment round trip: %v, bytes match %t", err, bytes.Equal(got, wire))
	}
	// pdfcpu's whole-document validator does not yet support PDF 2.0
	// associated files, so check the association directly.
	doc, err := api.ReadContext(t.Context(), bytes.NewReader(pdf), configuration())
	if err != nil {
		t.Fatalf("generated PDF validation: %v", err)
	}
	catalog, err := doc.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	refs, err := doc.DereferenceArray(catalog["AF"])
	if err != nil || len(refs) != 1 {
		t.Fatalf("associated file: %v", err)
	}
	spec, err := doc.DereferenceDict(refs[0])
	if err != nil || spec["AFRelationship"] != types.Name("Data") {
		t.Fatalf("associated file has no Data relationship: %v", err)
	}
	md, _, err := doc.DereferenceStreamDict(catalog["Metadata"])
	if err != nil || md == nil {
		t.Fatalf("PDF metadata: %v", err)
	}
	if err := doc.DecodeStream(md); err != nil {
		t.Fatal(err)
	}
	digest := canon.Sum(wire)
	if !bytes.Contains(md.Content, []byte(hex.EncodeToString(digest[:]))) {
		t.Fatal("metadata omits the bundle digest")
	}
}

func rewrite(t *testing.T, pdf []byte, change func(*model.Context, types.Dict, types.Dict)) []byte {
	t.Helper()
	doc, err := api.ReadContext(t.Context(), bytes.NewReader(pdf), configuration())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := doc.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	names, err := doc.DereferenceDict(catalog["Names"])
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := doc.DereferenceDict(names["EmbeddedFiles"])
	if err != nil {
		t.Fatal(err)
	}
	change(doc, catalog, embedded)
	var out bytes.Buffer
	if err := api.WriteContext(t.Context(), doc, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func replaceAttachment(t *testing.T, doc *model.Context, tree types.Dict, wire []byte) {
	t.Helper()
	spec, err := doc.DereferenceDict(tree["Names"].(types.Array)[1])
	if err != nil {
		t.Fatal(err)
	}
	ref, err := doc.NewEmbeddedStreamDict(bytes.NewReader(wire), time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	spec["EF"] = types.Dict{"F": *ref, "UF": *ref}
}

// annotate puts a second way to the attachment on the first page.
func annotate(t *testing.T, doc *model.Context, catalog, tree types.Dict) *types.IndirectRef {
	t.Helper()
	pages, err := doc.DereferenceDict(catalog["Pages"])
	if err != nil {
		t.Fatal(err)
	}
	page, err := doc.DereferenceDict(pages["Kids"].(types.Array)[0])
	if err != nil {
		t.Fatal(err)
	}
	ap := types.StreamDict{
		Dict: types.Dict{"Type": types.Name("XObject"), "Subtype": types.Name("Form"),
			"BBox": types.Array{types.Integer(0), types.Integer(0), types.Integer(20), types.Integer(20)}},
		Content: []byte("0 0 20 20 re S"),
	}
	if err := ap.Encode(); err != nil {
		t.Fatal(err)
	}
	ref, err := doc.IndRefForNewObject(ap)
	if err != nil {
		t.Fatal(err)
	}
	annotation, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Annot"), "Subtype": types.Name("FileAttachment"), "FS": tree["Names"].(types.Array)[1],
		"Rect": types.Array{types.Integer(40), types.Integer(40), types.Integer(60), types.Integer(60)},
		"AP":   types.Dict{"N": *ref},
	})
	if err != nil {
		t.Fatal(err)
	}
	page["Annots"] = types.Array{*annotation}
	return annotation
}

func TestHostileCarriers(t *testing.T) {
	_, pdf, _ := fixture(t)
	reasons := map[string]error{
		"missing": errAttachment, "two attachments": errAttachment, "file annotation": errAttachment, "file annotation as Info": errAttachment,
		"object limit": errPDF, "wrong attachment name": errAttachment,
		"oversized after decompression": errBundleSize, "three pages": errPages,
	}
	for name, change := range map[string]func(*model.Context, types.Dict, types.Dict){
		"missing": func(_ *model.Context, catalog, _ types.Dict) {
			delete(catalog, "AF")
			delete(catalog, "Names")
		},
		"two attachments": func(doc *model.Context, _ types.Dict, tree types.Dict) {
			data, err := doc.NewEmbeddedStreamDict(bytes.NewReader([]byte("second file")), time.Unix(0, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			name := types.StringLiteral("second.bin")
			file, err := doc.IndRefForNewObject(types.Dict{"Type": types.Name("Filespec"), "F": name, "EF": types.Dict{"F": *data}})
			if err != nil {
				t.Fatal(err)
			}
			tree["Names"] = append(tree["Names"].(types.Array), name, *file)
		},
		"file annotation": func(doc *model.Context, catalog, tree types.Dict) {
			annotate(t, doc, catalog, tree)
		},
		"file annotation as Info": func(doc *model.Context, catalog, tree types.Dict) {
			doc.Info = annotate(t, doc, catalog, tree)
		},
		"object limit": func(doc *model.Context, catalog, _ types.Dict) {
			refs := make(types.Array, 0, maxObjects)
			for range maxObjects {
				ref, err := doc.IndRefForNewObject(types.Integer(1))
				if err != nil {
					t.Fatal(err)
				}
				refs = append(refs, *ref)
			}
			catalog["ExampleObjects"] = refs
		},
		"wrong attachment name": func(_ *model.Context, _ types.Dict, tree types.Dict) {
			tree["Names"].(types.Array)[0] = types.StringLiteral("wrong.json")
		},
		"oversized after decompression": func(doc *model.Context, _ types.Dict, tree types.Dict) {
			replaceAttachment(t, doc, tree, bytes.Repeat([]byte{'.'}, MaxBundleBytes+1))
		},
		"three pages": func(doc *model.Context, catalog, _ types.Dict) {
			tree, err := doc.DereferenceDict(catalog["Pages"])
			if err != nil {
				t.Fatal(err)
			}
			child := tree["Kids"].(types.Array)[0]
			tree["Kids"] = types.Array{child, child, child}
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Extract(t.Context(), rewrite(t, pdf, change)); err != reasons[name] {
				t.Fatalf("got %v, want %v", err, reasons[name])
			}
		})
	}
	oneOfTwoPages := bytes.Replace(pdf, []byte("/Count 1/"), []byte("/Count 2/"), 1)
	if bytes.Equal(oneOfTwoPages, pdf) {
		t.Fatal("failed to change the page count")
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"truncated":        {pdf[:len(pdf)-10], errPDF},
		"false page count": {oneOfTwoPages, errPages},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Extract(t.Context(), tc.data); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := Extract(t.Context(), make([]byte, MaxPDFBytes+1)); err == nil {
		t.Fatal("accepted an oversized PDF")
	}
}

// startxref returns the file up to its last startxref, then the given bytes and
// a startxref that points at the first of them.
func startxref(t *testing.T, pdf, inserted []byte, from int) []byte {
	t.Helper()
	end := bytes.LastIndex(pdf, []byte("startxref"))
	if from < 0 || end < from {
		t.Fatalf("cannot place an offset: from %d, startxref at %d", from, end)
	}
	changed := append(bytes.Clone(pdf[:from]), inserted...)
	changed = append(changed, pdf[from:end]...)
	return fmt.Appendf(changed, "startxref\n%d\n%%%%EOF\n", from)
}

func TestForgedXrefOffset(t *testing.T) {
	_, pdf, _ := fixture(t)
	const inStream = "xref\n0 1\n0000000000 65535 f \ntrailer\n<</Size 1>>\n"
	withStream := rewrite(t, pdf, func(doc *model.Context, catalog, _ types.Dict) {
		sd := types.StreamDict{Dict: types.NewDict(), Content: []byte("text\n" + inStream)}
		if err := sd.Encode(); err != nil {
			t.Fatal(err)
		}
		ref, err := doc.IndRefForNewObject(sd)
		if err != nil {
			t.Fatal(err)
		}
		catalog["ExampleStream"] = *ref
	})
	table := bytes.LastIndex(pdf, []byte("\nxref")) + 1
	if _, err := Extract(t.Context(), startxref(t, pdf, nil, table)); err != nil {
		t.Fatalf("the genuine offset is refused: %v", err)
	}
	for _, tc := range []struct {
		name     string
		data     []byte
		parsed   bool  // The offset passes for a cross-reference section, so the parser runs.
		repaired error // What the parser then says, if this case is about that.
	}{
		{"inside the header", startxref(t, pdf, nil, 1), false, nil},
		{"ordinary data", startxref(t, pdf, nil, bytes.Index(pdf, []byte("/Type/Catalog"))), false, nil},
		{"text inside a stream", startxref(t, withStream, nil, bytes.Index(withStream, []byte(inStream))), true, nil},
		{"another object", startxref(t, pdf, nil, bytes.Index(pdf, []byte("\n2 0 obj"))+1), true, errRepair},
		{"object header before the table", startxref(t, pdf, []byte("99 0 obj\n"), table), true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Extract(t.Context(), tc.data); err != errPDF {
				t.Fatalf("got %v, want %v", err, errPDF)
			}
			match := pdfTrailer.FindSubmatch(bytes.TrimSpace(tc.data))
			if match == nil {
				t.Fatal("the file has no startxref")
			}
			offset, err := strconv.Atoi(string(match[1]))
			if err != nil {
				t.Fatal(err)
			}
			if at := tc.data[offset:]; (isXrefTable(at) || xrefStream.Match(at)) != tc.parsed {
				t.Fatalf("the case does not reach the check it is about: %q", at[:20])
			}
			if tc.repaired != nil {
				if _, err := parse(t.Context(), tc.data); !errors.Is(err, tc.repaired) {
					t.Fatalf("parser: got %v, want %v", err, tc.repaired)
				}
			}
		})
	}
}

// Many lines that end in "obj" keep the parser's repair busy for minutes, and
// it does not look at the context.
func TestExtractDoesNotRepair(t *testing.T) {
	hostile := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("1 0 obj\n"), 300_000)...)
	hostile = append(hostile, "startxref\n9\n%%EOF\n"...)
	done := make(chan error, 1)
	go func() {
		_, err := Extract(context.Background(), hostile)
		done <- err
	}()
	select {
	case err := <-done:
		if err != errPDF {
			t.Fatalf("got %v, want %v", err, errPDF)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still busy after 10 seconds")
	}
}

func TestExtractStopsWithItsContext(t *testing.T) {
	_, pdf, _ := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	r := &carrierReader{ctx: ctx, pdf: bytes.NewReader(pdf)}
	if _, err := r.Read(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := r.Read(make([]byte, 8)); err != context.Canceled {
		t.Errorf("read after the end of the context: %v", err)
	}
	if _, err := r.Seek(9, io.SeekStart); err != context.Canceled {
		t.Errorf("seek after the end of the context: %v", err)
	}
	if _, err := Extract(ctx, pdf); err != context.Canceled {
		t.Errorf("Extract after the end of its context: %v", err)
	}
}

func TestLetterEmbedsAFontWhereNeeded(t *testing.T) {
	wire, pdf, _ := fixture(t)
	if bytes.Contains(pdf, []byte("/FontFile2")) {
		t.Error("a letter in Western European characters carries a font")
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	b.Grant.Tester.Name = "\u0141ukasz \u0418\u0432\u0430\u043d\u043e\u0432"
	if wire, err = b.Canonical(); err != nil {
		t.Fatal(err)
	}
	if pdf, err = Build(t.Context(), wire, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := Extract(t.Context(), pdf); err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("letter with an embedded font: %v, bytes match %t", err, bytes.Equal(got, wire))
	}
	first := glyph('\u0141')
	drawn := fmt.Sprintf(" /Unicode 10 Tf <%04x> Tj /Body 10 Tf <%x> Tj", first, "ukasz ")
	if first == 0 || !bytes.Contains(pdf, []byte(drawn)) || !bytes.Contains(pdf, []byte("/FontFile2")) {
		t.Errorf("the page does not draw the name with the embedded font: %q", drawn)
	}
	if m := toUnicodeMap([]rune{'\u0141'}); !bytes.Contains(m, fmt.Appendf(nil, "<%04X> <0141>", first)) {
		t.Errorf("the character cannot be copied from the page: %s", m)
	}
	// Every glyph must be as wide as one column of Courier.
	advance, err := unicodeFont().GlyphAdvance(nil, sfnt.GlyphIndex(first), fixed.I(1000), font.HintingNone)
	if err != nil || advance.Round() != 600 {
		t.Errorf("advance %v, want 600: %v", advance, err)
	}
}

func TestBuildAddresses(t *testing.T) {
	wire, _, _ := fixture(t)
	shown := func(pdf []byte, text string) bool { return bytes.Contains(pdf, fmt.Appendf(nil, "%x", text)) }
	pdf, err := BuildWithServer(t.Context(), wire, "https://scopex.example.test/", "")
	if err != nil {
		t.Fatal(err)
	}
	if !shown(pdf, "https://scopex.example.test") || !shown(pdf, "https://scopex.example.test/verify") {
		t.Error("the letter must name the server and its page to check the letter on")
	}
	pdf, err = BuildWithServer(t.Context(), wire, "https://scopex.example.test", "https://check.example.test/letter")
	if err != nil {
		t.Fatal(err)
	}
	if !shown(pdf, "https://check.example.test/letter") || shown(pdf, "https://scopex.example.test/verify") {
		t.Error("the letter must name the given verification page only")
	}
	if pdf, err = BuildWithServer(t.Context(), wire, "", ""); err != nil || shown(pdf, "Verify URL") {
		t.Errorf("without a server the letter must name no page: %v", err)
	}
	for _, server := range []string{"http://scopex.example.test", "https://scopex.example.test/path", "https://user@scopex.example.test",
		"https://scopex.example.test?q", "scopex.example.test", "https://" + strings.Repeat("s", maxServerURL)} {
		if _, err := BuildWithServer(t.Context(), wire, server, ""); err == nil {
			t.Errorf("accepted the server address %q", server)
		}
	}
}

func TestOnlyTheBundleIsVerified(t *testing.T) {
	wire, pdf, policy := fixture(t)
	at := time.Date(2026, 12, 5, 12, 1, 0, 0, time.UTC)
	check := func(pdf []byte) verify.Verdict {
		t.Helper()
		data, err := Extract(t.Context(), pdf)
		if err != nil {
			t.Fatal(err)
		}
		return verify.VerifyBytes(t.Context(), data, "test.example.test", at, policy, nil)
	}
	initial := check(pdf)
	// Authentic, but nobody was asked about a revocation.
	if initial.Status != verify.ValidWithWarnings {
		t.Fatalf("expected an authentic fixture: %+v", initial)
	}

	tampered := bytes.Replace(wire, []byte("<fixture>"), []byte("<changed>"), 1)
	changedBundle := rewrite(t, pdf, func(doc *model.Context, _ types.Dict, tree types.Dict) {
		replaceAttachment(t, doc, tree, tampered)
	})
	if verdict := check(changedBundle); verdict.Status != verify.Invalid || verdict.Reasons[0] != verify.SignatureInvalid {
		t.Fatalf("changed bundle verdict: %+v", verdict)
	}

	changedText := bytes.Replace(pdf, []byte("Scopex authorisation letter"), []byte("FORGED document authorising"), 1)
	if bytes.Equal(changedText, pdf) || len(changedText) != len(pdf) {
		t.Fatal("failed to change the visible title")
	}
	digest := canon.Sum(wire)
	changedText = bytes.Replace(changedText, []byte(hex.EncodeToString(digest[:])), bytes.Repeat([]byte{'0'}, 64), 1)
	for _, action := range []string{"JavaScript", "Launch"} {
		t.Run(action, func(t *testing.T) {
			changed := rewrite(t, changedText, func(_ *model.Context, catalog, _ types.Dict) {
				catalog["OpenAction"] = types.Dict{"S": types.Name(action), "F": types.StringLiteral("untrusted-program"), "JS": types.StringLiteral("untrusted-script")}
			})
			before, _ := json.Marshal(initial)
			after, _ := json.Marshal(check(changed))
			if !bytes.Equal(before, after) {
				t.Fatal("PDF text, metadata or action influenced the verdict")
			}
		})
	}
}

func TestLongLetterAndCompressedXref(t *testing.T) {
	wire, _, _ := fixture(t)
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	b.Grant.Targets, b.Grant.Exclusions = nil, nil
	for i := range 100 {
		b.Grant.Targets = append(b.Grant.Targets, grant.Target{
			Selector: grant.Selector{Type: grant.Domain, Domain: fmt.Sprintf("host-%03d.example.test", i)}, Basis: grant.OrgDomain,
		})
		b.Grant.Exclusions = append(b.Grant.Exclusions, grant.Selector{
			Type: grant.Domain, Domain: fmt.Sprintf("excluded-%03d.example.test", i),
		})
	}
	address := "https://scopex.example.test/verify"
	pages := letter(b, "", address)
	if len(pages) != 2 || len(pages[0]) > linesPerPage || len(pages[1]) > linesPerPage {
		t.Fatalf("letter pagination: %d pages", len(pages))
	}
	var notice, verification bool
	for _, page := range pages {
		for _, line := range page {
			notice = notice || bytes.Contains([]byte(line.text), []byte("further entries in the attached bundle"))
		}
	}
	for _, line := range pages[1] {
		verification = verification || bytes.Contains([]byte(line.text), []byte(address))
	}
	if !notice || !verification {
		t.Fatal("missing omission notice or verification URL")
	}
	wire, err = b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := Build(t.Context(), wire, address)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := rewrite(t, pdf, func(doc *model.Context, _, _ types.Dict) {
		doc.WriteXRefStream = true
		doc.WriteObjectStream = true
	})
	if got, err := Extract(t.Context(), rewritten); err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("two-page letter with a compressed xref: %v; bytes match %t", err, bytes.Equal(got, wire))
	}
}

func TestLetterStatesBasisAndStatuses(t *testing.T) {
	wire, _, _ := fixture(t)
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, page := range letter(b, "", "") {
		for _, line := range page {
			text = append(text, line.text)
		}
	}
	all := strings.Join(text, " ")
	for _, want := range []string{
		"*.example.test [basis: org-domain]", "192.0.2.0/24 [basis: asserted, claimed not proven]",
		"--activity ACTIVITY", "valid-with-warnings:", "target-partially-excluded:", "activity-not-authorised:",
		"tester-unbound:", "nobody proved it", "Any other status: do not test",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("letter lacks %q", want)
		}
	}
}

// FuzzExtract feeds mutated carriers to Extract. Each input must return,
// without a panic, inside a 2 second budget.
func FuzzExtract(f *testing.F) {
	wire, err := os.ReadFile("../../testdata/golden/bundle.json")
	if err != nil {
		f.Fatal(err)
	}
	pdf, err := Build(context.Background(), wire, "https://scopex.example.test/verify")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pdf)
	f.Add(pdf[:len(pdf)/2])
	f.Add([]byte("%PDF-1.7\nstartxref\n9\n%%EOF"))
	f.Add([]byte("%PDF-2.0\nxref\n0 1\n0000000000 65535 f \ntrailer<</Size 1/Root 1 0 R>>\nstartxref\n9\n%%EOF"))
	f.Fuzz(func(t *testing.T, data []byte) {
		const budget = 2 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			_, _ = Extract(ctx, data)
		}()
		select {
		case p := <-done:
			if p != nil {
				t.Fatalf("Extract panicked: %v", p)
			}
		case <-time.After(budget):
			t.Fatalf("Extract exceeded %s on a %d byte input", budget, len(data))
		}
	})
}
