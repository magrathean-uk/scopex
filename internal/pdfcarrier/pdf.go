// Package pdfcarrier carries exact Scopex bundle bytes in a human-readable PDF.
package pdfcarrier

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
)

const (
	AttachmentName = "scopex-bundle.json"
	MaxBundleBytes = 2 << 20
	MaxPDFBytes    = 4 << 20
	maxServerURL   = 100
	maxVerifyURL   = 190
	verifyPage     = "/verify"
	maxPages       = 2
	maxObjects     = 128
	maxDepth       = 24
)

func configuration() *model.Configuration {
	c := model.NewStatelessConfiguration()
	c.ValidationMode = model.ValidationStrict
	c.WriteObjectStream = false
	c.WriteXRefStream = false
	c.Limits.MaxInputBytes = MaxPDFBytes
	c.Limits.MaxObjectBytes = 64 << 10
	c.Limits.MaxStreamBytes = MaxPDFBytes
	c.Limits.MaxDecodeBytes = MaxBundleBytes
	c.Limits.MaxObjectCount = maxObjects
	c.Limits.MaxObjectStreamCount = maxObjects
	c.Limits.MaxObjectStreamFirst = 8 << 10
	c.Limits.MaxXRefEntries = maxObjects
	c.Limits.MaxRecursionDepth = maxDepth
	return c
}

// Build renders the letter and embeds the original bundle verbatim. An
// optional verification URL is printed as text. A reader must still verify
// the bundle against an independently trusted log key.
func Build(ctx context.Context, wire []byte, verifyURL string) ([]byte, error) {
	return BuildWithServer(ctx, wire, "", verifyURL)
}

// BuildWithServer is Build for a letter whose printed command also asks a
// server whether the grant was revoked. Without a verification URL of its own
// the letter then names the page that every scopexd serves at /verify.
func BuildWithServer(ctx context.Context, wire []byte, serverURL, verifyURL string) ([]byte, error) {
	if len(wire) == 0 || len(wire) > MaxBundleBytes {
		return nil, errors.New("bundle must be between 1 byte and 2 MiB")
	}
	if serverURL != "" {
		u, ok := printableURL(serverURL, maxServerURL)
		if !ok || (u.Path != "" && u.Path != "/") {
			return nil, errors.New("server URL must be a short HTTPS address without credentials, path, query or fragment")
		}
		u.Path = ""
		serverURL = u.String()
		if verifyURL == "" {
			verifyURL = serverURL + verifyPage
		}
	}
	if verifyURL != "" {
		u, ok := printableURL(verifyURL, maxVerifyURL)
		if !ok {
			return nil, errors.New("verification URL must be a short HTTPS URL without credentials, query or fragment")
		}
		verifyURL = u.String()
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		return nil, errors.New("invalid bundle")
	}
	doc, err := pdfcpu.CreateContextWithXRefTable(configuration(), &types.Dim{Width: 595, Height: 842})
	if err != nil {
		return nil, err
	}
	version := model.V20
	doc.HeaderVersion = &version
	catalog, err := doc.Catalog()
	if err != nil {
		return nil, err
	}
	if err := addPages(doc, catalog, letter(b, serverURL, verifyURL)); err != nil {
		return nil, err
	}

	file, err := doc.NewEmbeddedStreamDict(bytes.NewReader(wire), b.Grant.IssuedAt)
	if err != nil {
		return nil, err
	}
	filename := types.StringLiteral(AttachmentName)
	spec, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Filespec"), "F": filename, "UF": filename,
		"AFRelationship": types.Name("Data"), "EF": types.Dict{"F": *file, "UF": *file},
	})
	if err != nil {
		return nil, err
	}
	catalog["Names"] = types.Dict{"EmbeddedFiles": types.Dict{"Names": types.Array{filename, *spec}}}
	catalog["AF"] = types.Array{*spec}

	// Include the digest in metadata for display or inventory only.
	digest := canon.Sum(wire)
	metadata := []byte(`<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:scopex="https://scopex.dev/ns/pdf/1/">
<scopex:bundleSHA256>` + hex.EncodeToString(digest[:]) + `</scopex:bundleSHA256>
</rdf:Description>
</rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>`)
	stream := types.StreamDict{Dict: types.Dict{"Type": types.Name("Metadata"), "Subtype": types.Name("XML")}, Content: metadata}
	if err := stream.Encode(); err != nil {
		return nil, err
	}
	metaRef, err := doc.IndRefForNewObject(stream)
	if err != nil {
		return nil, err
	}
	catalog["Metadata"] = *metaRef
	doc.Title = "Scopex authorisation letter"

	var out bytes.Buffer
	if err := api.WriteContext(ctx, doc, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// printableURL accepts an HTTPS URL that fits the letter and holds nothing
// that a reader should not see there.
func printableURL(raw string, limit int) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#") || len(u.String()) > limit {
		return nil, false
	}
	return u, true
}

func addPages(doc *model.Context, catalog types.Dict, pages [][]letterLine) error {
	parent := catalog["Pages"].(types.IndirectRef)
	tree, err := doc.DereferenceDict(parent)
	if err != nil {
		return err
	}
	font, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Font"), "Subtype": types.Name("Type1"),
		"BaseFont": types.Name("Courier"), "Encoding": types.Name("WinAnsiEncoding"),
	})
	if err != nil {
		return err
	}
	heading, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Font"), "Subtype": types.Name("Type1"),
		"BaseFont": types.Name("Helvetica-Bold"), "Encoding": types.Name("WinAnsiEncoding"),
	})
	if err != nil {
		return err
	}
	fonts := types.Dict{"Body": *font, "Heading": *heading}
	if used := embeddedRunes(pages); len(used) != 0 {
		embedded, err := addUnicodeFont(doc, used)
		if err != nil {
			return err
		}
		fonts["Unicode"] = *embedded
	}
	kids := make(types.Array, 0, len(pages))
	for i, page := range pages {
		// Leave letter streams uncompressed. They are small and independent of
		// the Flate-compressed attachment.
		sd := types.StreamDict{Dict: types.NewDict(), Content: renderPage(page, i+1, len(pages))}
		if err := sd.Encode(); err != nil {
			return err
		}
		content, err := doc.IndRefForNewObject(sd)
		if err != nil {
			return err
		}
		ref, err := doc.IndRefForNewObject(types.Dict{
			"Type": types.Name("Page"), "Parent": parent, "Contents": *content,
			"Resources": types.Dict{"Font": fonts},
		})
		if err != nil {
			return err
		}
		kids = append(kids, *ref)
	}
	tree["Kids"], tree["Count"] = kids, types.Integer(len(kids))
	doc.PageCount = len(kids)
	return nil
}
