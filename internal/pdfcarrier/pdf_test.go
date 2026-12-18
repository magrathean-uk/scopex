package pdfcarrier

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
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

func TestHostileCarriers(t *testing.T) {
	_, pdf, _ := fixture(t)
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
			page["Annots"] = types.Array{types.Dict{
				"Type": types.Name("Annot"), "Subtype": types.Name("FileAttachment"), "FS": tree["Names"].(types.Array)[1],
				"Rect": types.Array{types.Integer(40), types.Integer(40), types.Integer(60), types.Integer(60)},
				"AP":   types.Dict{"N": *ref},
			}}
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
		"false page count": func(doc *model.Context, catalog, _ types.Dict) {
			tree, err := doc.DereferenceDict(catalog["Pages"])
			if err != nil {
				t.Fatal(err)
			}
			child := tree["Kids"].(types.Array)[0]
			tree["Kids"] = types.Array{child, child, child}
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Extract(t.Context(), rewrite(t, pdf, change)); err == nil {
				t.Fatal("accepted hostile PDF")
			}
		})
	}
	fabricated := pdfTrailer.ReplaceAll(bytes.TrimSpace(pdf), []byte("\nstartxref\n1\n%%EOF"))
	for name, data := range map[string][]byte{
		"truncated":                  pdf[:len(pdf)-10],
		"truncated with forged xref": append(bytes.Clone(pdf[:len(pdf)/2]), []byte("\nstartxref\n1\n%%EOF")...),
		"forged xref offset":         fabricated,
		"oversized":                  make([]byte, MaxPDFBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Extract(t.Context(), data); err == nil {
				t.Fatal("accepted hostile PDF")
			}
		})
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
	if initial.Status != verify.Valid {
		t.Fatalf("expected valid fixture: %+v", initial)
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
	pages := letter(b, address)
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
	for _, page := range letter(b, "") {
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
