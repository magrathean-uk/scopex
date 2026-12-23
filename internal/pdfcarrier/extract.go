package pdfcarrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strconv"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/filter"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

var (
	errPDF        = errors.New("invalid PDF carrier")
	errRepair     = errors.New("PDF needs a repair of its cross-reference data")
	errPages      = errors.New("PDF must contain one or two pages")
	errAttachment = errors.New("PDF must contain exactly one embedded scopex-bundle.json")
	errBundleSize = errors.New("embedded bundle must be between 1 byte and 2 MiB")
	pdfTrailer    = regexp.MustCompile(`(?:^|[\r\n])startxref[\x00\t\n\f\r ]+([0-9]{1,10})[\x00\t\n\f\r ]+%%EOF\z`)
	xrefStream    = regexp.MustCompile(`^[0-9]+[\x00\t\n\f\r ]+[0-9]+[\x00\t\n\f\r ]+obj[\x00\t\n\f\r ]`)
)

// Extract returns only the bytes of the embedded bundle. It never renders the
// PDF, follows actions, or interprets letter content or document metadata.
func Extract(ctx context.Context, pdf []byte) (attachment []byte, err error) {
	// The PDF parser is third-party code fed hostile input; a panic there is
	// an invalid carrier, never a crash of the verifier.
	defer func() {
		if recover() != nil {
			attachment, err = nil, errPDF
		}
	}()
	attachment, err = extract(ctx, pdf)
	if err != nil && ctx.Err() != nil {
		// Not a statement about the file: the caller ran out of time.
		err = ctx.Err()
	}
	return attachment, err
}

func extract(ctx context.Context, pdf []byte) ([]byte, error) {
	if len(pdf) > MaxPDFBytes {
		return nil, errors.New("PDF exceeds 4 MiB")
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return nil, errPDF
	}
	end := max(0, len(pdf)-1024)
	tail := bytes.TrimRight(pdf[end:], "\x00\t\n\f\r ")
	match := pdfTrailer.FindSubmatchIndex(tail)
	if match == nil {
		return nil, errPDF
	}
	offset, err := strconv.Atoi(string(tail[match[2]:match[3]]))
	if err != nil || offset < 9 || offset >= end+match[0] {
		return nil, errPDF
	}
	xref := pdf[offset:min(offset+64, len(pdf))]
	isTable := isXrefTable(xref)
	if !isTable && !xrefStream.Match(xref) {
		return nil, errPDF
	}
	doc, err := parse(ctx, pdf)
	if err != nil || doc.Read.RepairOffset != 0 || doc.Write.OffsetPrevXRef == nil ||
		*doc.Write.OffsetPrevXRef != int64(offset) || (!isTable && !doc.Read.UsingXRefStreams) ||
		doc.Encrypt != nil || len(doc.Table) > maxObjects {
		return nil, errPDF
	}
	catalog, err := doc.Catalog()
	if err != nil || catalog["Type"] != types.Name("Catalog") {
		return nil, errPDF
	}
	tree := treeReader{doc: doc, seen: make(map[types.IndirectRef]bool)}
	if count, ok := tree.pages(catalog["Pages"], 0); !ok || count == 0 {
		return nil, errPages
	}

	tree.seen = make(map[types.IndirectRef]bool)
	names, err := doc.DereferenceDict(catalog["Names"])
	if err != nil || names == nil {
		return nil, errAttachment
	}
	file := tree.fileSpec(names["EmbeddedFiles"], 0)
	if file == nil {
		return nil, errAttachment
	}
	if af, exists := catalog["AF"]; exists {
		refs, err := doc.DereferenceArray(af)
		ref, indirect := file.(types.IndirectRef)
		if err != nil || len(refs) != 1 || !indirect || refs[0] != ref {
			return nil, errAttachment
		}
	}
	if !singleAttachment(ctx, doc) {
		return nil, errAttachment
	}
	return extractFile(doc, file)
}

func parse(ctx context.Context, pdf []byte) (*model.Context, error) {
	return api.ReadContext(ctx, &carrierReader{ctx: ctx, pdf: bytes.NewReader(pdf)}, configuration())
}

// carrierReader is the parser's only access to the file, and stops two things
// that the parser has no setting for. Its loops do not all ask ctx, so every
// read does. And if the cross-reference data is broken, it searches the whole
// file for objects instead. That repair can take minutes for a crafted file and
// can find another attachment than a strict reader, so it must not begin: it is
// the only step that goes back to the start after the header has been read.
type carrierReader struct {
	ctx    context.Context
	pdf    *bytes.Reader
	header bool
}

func (r *carrierReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.pdf.Read(p)
}

func (r *carrierReader) Seek(offset int64, whence int) (int64, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if offset == 0 && whence == io.SeekStart {
		if r.header {
			return 0, errRepair
		}
		r.header = true
	}
	return r.pdf.Seek(offset, whence)
}

func isXrefTable(raw []byte) bool {
	return len(raw) > 4 && bytes.HasPrefix(raw, []byte("xref")) && bytes.ContainsRune([]byte("\x00\t\n\f\r "), rune(raw[4]))
}

type treeReader struct {
	doc  *model.Context
	seen map[types.IndirectRef]bool
}

func (r treeReader) node(o types.Object, depth int) types.Dict {
	if depth >= maxDepth {
		return nil
	}
	if ref, ok := o.(types.IndirectRef); ok {
		if r.seen[ref] {
			return nil
		}
		r.seen[ref] = true
	}
	d, err := r.doc.DereferenceDict(o)
	if err != nil {
		return nil
	}
	return d
}

func (r treeReader) pages(o types.Object, depth int) (int, bool) {
	d := r.node(o, depth)
	if depth > 0 && d["Type"] == types.Name("Page") {
		return 1, true
	}
	if d["Type"] != types.Name("Pages") {
		return 0, false
	}
	declared, err := r.doc.DereferenceInteger(d["Count"])
	if err != nil || declared == nil || *declared < 1 || *declared > maxPages {
		return 0, false
	}
	kids, err := r.doc.DereferenceArray(d["Kids"])
	if err != nil || len(kids) == 0 || len(kids) > maxPages {
		return 0, false
	}
	count := 0
	for _, child := range kids {
		n, ok := r.pages(child, depth+1)
		count += n
		if !ok || count > maxPages {
			return 0, false
		}
	}
	return count, count == declared.Value()
}

// A single-entry name tree can only have one child at each branch.
func (r treeReader) fileSpec(o types.Object, depth int) types.Object {
	d := r.node(o, depth)
	if d == nil {
		return nil
	}
	if kids, exists := d["Kids"]; exists {
		if _, alsoLeaf := d["Names"]; alsoLeaf {
			return nil
		}
		a, err := r.doc.DereferenceArray(kids)
		if err != nil || len(a) != 1 {
			return nil
		}
		return r.fileSpec(a[0], depth+1)
	}
	a, err := r.doc.DereferenceArray(d["Names"])
	if err != nil || len(a) != 2 || !isAttachmentName(r.doc, a[0]) {
		return nil
	}
	return a[1]
}

func isAttachmentName(doc *model.Context, o types.Object) bool {
	name, err := doc.DereferenceStringOrHexLiteral(o, model.V10, nil)
	return err == nil && name == AttachmentName
}

// Also reject alternate attachment locations, including file annotations and
// file specs outside the catalogue name tree. Walk direct containers only;
// the xref table supplies each indirect object once. No object is left out for
// its role, because a page can also use the one that the trailer names as Info.
func singleAttachment(ctx context.Context, doc *model.Context) bool {
	var specs, streams int
	var scan func(types.Object, bool, int) bool
	scan = func(o types.Object, catalog bool, depth int) bool {
		if depth > maxDepth {
			return false
		}
		switch v := o.(type) {
		case types.Dict:
			if v["Subtype"] == types.Name("FileAttachment") || (!catalog && v["AF"] != nil) {
				return false
			}
			if v["EF"] != nil {
				specs++
			}
			for _, value := range v {
				if !scan(value, false, depth+1) {
					return false
				}
			}
		case types.Array:
			for _, value := range v {
				if !scan(value, false, depth+1) {
					return false
				}
			}
		case types.StreamDict:
			if v.Dict["Type"] == types.Name("EmbeddedFile") {
				streams++
			}
			return scan(v.Dict, false, depth)
		}
		return specs <= 1 && streams <= 1
	}
	for id, entry := range doc.Table {
		if ctx.Err() != nil {
			return false
		}
		if entry == nil || entry.Free || entry.Generation == nil {
			continue
		}
		ref := types.NewIndirectRef(id, *entry.Generation)
		o, err := doc.Dereference(*ref)
		if err != nil || !scan(o, doc.Root != nil && *doc.Root == *ref, 0) {
			return false
		}
	}
	return specs == 1 && streams == 1
}

func extractFile(doc *model.Context, file types.Object) ([]byte, error) {
	spec, err := doc.DereferenceDict(file)
	if err != nil || !isAttachmentName(doc, spec["F"]) {
		return nil, errAttachment
	}
	if name, exists := spec["UF"]; exists && !isAttachmentName(doc, name) {
		return nil, errAttachment
	}
	ef, err := doc.DereferenceDict(spec["EF"])
	if err != nil || ef == nil {
		return nil, errAttachment
	}
	ref, ok := ef["F"].(types.IndirectRef)
	if !ok {
		return nil, errAttachment
	}
	for key, value := range ef {
		if (key != "F" && key != "UF") || value != ref {
			return nil, errAttachment
		}
	}
	sd, _, err := doc.DereferenceStreamDict(ref)
	if err != nil || sd == nil || sd.Dict["Type"] != types.Name("EmbeddedFile") || sd.Dict["F"] != nil {
		return nil, errAttachment
	}
	if len(sd.FilterPipeline) > 0 && (!sd.HasSoleFilterNamed(filter.Flate) || len(sd.FilterPipeline[0].DecodeParms) != 0) {
		return nil, errAttachment
	}
	if err := sd.DecodeWithLimit(MaxBundleBytes); err != nil {
		if errors.Is(err, filter.ErrDecodeLimitExceeded) {
			return nil, errBundleSize
		}
		return nil, errAttachment
	}
	if len(sd.Content) == 0 || len(sd.Content) > MaxBundleBytes {
		return nil, errBundleSize
	}
	return sd.Content, nil
}
