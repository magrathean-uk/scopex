package pdfcarrier

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sync"
	"unicode/utf16"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/text/encoding/charmap"
)

// The built-in PDF fonts stop at Windows-1252. Go Mono adds Central European
// Latin, Turkish, Greek and Cyrillic letters. Its advance is 600 units, the
// same as Courier, so one glyph stays one column of the letter.
const unicodeFontName = "GoMono"

var unicodeFont = sync.OnceValue(func() *sfnt.Font {
	font, err := sfnt.Parse(gomono.TTF)
	if err != nil {
		return nil
	}
	return font
})

// glyph returns the glyph number of r in the embedded font, 0 if it has none.
func glyph(r rune) uint16 {
	font := unicodeFont()
	if font == nil {
		return 0
	}
	index, err := font.GlyphIndex(nil, r)
	if err != nil {
		return 0
	}
	return uint16(index)
}

// textRun is a piece of a row in one font: Windows-1252 bytes for the built-in
// fonts, two-byte glyph numbers for the embedded one.
type textRun struct {
	embedded bool
	codes    []byte
}

func textRuns(row string) []textRun {
	var runs []textRun
	for _, r := range row {
		b, western := charmap.Windows1252.EncodeRune(r)
		if n := len(runs); n == 0 || runs[n-1].embedded == western {
			runs = append(runs, textRun{embedded: !western})
		}
		last := &runs[len(runs)-1]
		if western {
			last.codes = append(last.codes, b)
		} else {
			g := glyph(r)
			last.codes = append(last.codes, byte(g>>8), byte(g))
		}
	}
	return runs
}

// embeddedRunes lists the characters that need the embedded font, one for each
// glyph and in the order of their first use.
func embeddedRunes(pages [][]letterLine) []rune {
	var used []rune
	seen := make(map[uint16]bool)
	for _, page := range pages {
		for _, line := range page {
			for _, r := range line.text {
				if _, western := charmap.Windows1252.EncodeRune(r); western {
					continue
				}
				if g := glyph(r); !seen[g] {
					seen[g] = true
					used = append(used, r)
				}
			}
		}
	}
	return used
}

// addUnicodeFont embeds the font. The ToUnicode map lets a reader search and
// copy the characters in used.
func addUnicodeFont(doc *model.Context, used []rune) (*types.IndirectRef, error) {
	stream := func(content []byte) (*types.IndirectRef, error) {
		sd, err := doc.NewStreamDictForBuf(content)
		if err != nil {
			return nil, err
		}
		sd.InsertInt("Length1", len(content))
		if err := sd.Encode(); err != nil {
			return nil, err
		}
		return doc.IndRefForNewObject(*sd)
	}
	file, err := stream(gomono.TTF)
	if err != nil {
		return nil, err
	}
	toUnicode, err := stream(toUnicodeMap(used))
	if err != nil {
		return nil, err
	}
	// Metrics of Go Mono in thousandths of the font size.
	descriptor, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("FontDescriptor"), "FontName": types.Name(unicodeFontName),
		"Flags":       types.Integer(1 | 4), // Fixed pitch, not limited to Latin.
		"FontBBox":    types.Array{types.Integer(0), types.Integer(-211), types.Integer(600), types.Integer(1119)},
		"ItalicAngle": types.Integer(0), "Ascent": types.Integer(945), "Descent": types.Integer(-211),
		"CapHeight": types.Integer(723), "StemV": types.Integer(80), "FontFile2": *file,
	})
	if err != nil {
		return nil, err
	}
	descendant, err := doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Font"), "Subtype": types.Name("CIDFontType2"), "BaseFont": types.Name(unicodeFontName),
		"CIDSystemInfo": types.Dict{
			"Registry": types.StringLiteral("Adobe"), "Ordering": types.StringLiteral("Identity"), "Supplement": types.Integer(0),
		},
		"FontDescriptor": *descriptor, "DW": types.Integer(600), "CIDToGIDMap": types.Name("Identity"),
	})
	if err != nil {
		return nil, err
	}
	return doc.IndRefForNewObject(types.Dict{
		"Type": types.Name("Font"), "Subtype": types.Name("Type0"), "BaseFont": types.Name(unicodeFontName),
		"Encoding": types.Name("Identity-H"), "DescendantFonts": types.Array{*descendant}, "ToUnicode": *toUnicode,
	})
}

func toUnicodeMap(used []rune) []byte {
	var out bytes.Buffer
	out.WriteString(`/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
`)
	// A block may hold 100 entries at most.
	for len(used) != 0 {
		n := min(len(used), 100)
		fmt.Fprintf(&out, "%d beginbfchar\n", n)
		for _, r := range used[:n] {
			var text []byte
			for _, unit := range utf16.AppendRune(nil, r) {
				text = append(text, byte(unit>>8), byte(unit))
			}
			fmt.Fprintf(&out, "<%04X> <%s>\n", glyph(r), hex.EncodeToString(text))
		}
		out.WriteString("endbfchar\n")
		used = used[n:]
	}
	out.WriteString(`endcmap
CMapName currentdict /CMap defineresource pop
end
end`)
	return out.Bytes()
}
