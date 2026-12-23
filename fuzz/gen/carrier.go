package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
)

// The PDF library numbers and orders the fonts in the random order of a map and
// takes the file identifier from the clock. The generator therefore writes the
// objects of a carrier out again: in the order in which the catalogue leads to
// them, with a fixed identifier.
const fileID = "/ID[<00000000000000000000000000000000> <00000000000000000000000000000000>]"

var (
	carrierEnd   = regexp.MustCompile(`/Root ([0-9]+) 0 R[^>]*>>\nstartxref\n([0-9]+)\n%%EOF\n$`)
	objectOffset = regexp.MustCompile(`([0-9]{10}) 00000 n \n`)
	reference    = regexp.MustCompile(`[0-9]+ 0 R`)
)

// object is one indirect object: a dictionary, and the stream data if it has any.
type object struct {
	dict, stream []byte
}

// carrier is a PDF of the repository's own writer. The object at index i has the
// number i+1, and the first one is the catalogue.
type carrier struct {
	header  []byte
	objects []object
}

// newCarrier builds a carrier for a bundle and makes sure that it gives the bundle back.
func newCarrier(wire []byte, verifyURL string) (carrier, error) {
	pdf, err := pdfcarrier.Build(context.Background(), wire, verifyURL)
	if err != nil {
		return carrier{}, err
	}
	c, err := readCarrier(pdf)
	if err != nil {
		return carrier{}, err
	}
	again, err := pdfcarrier.Extract(context.Background(), c.table())
	if err != nil || !bytes.Equal(again, wire) {
		return carrier{}, fmt.Errorf("the rewritten carrier does not give its bundle back: %v", err)
	}
	return c, nil
}

func readCarrier(pdf []byte) (carrier, error) {
	bad := errors.New("the PDF writer changed its layout: update fuzz/gen/carrier.go")
	end := carrierEnd.FindSubmatch(pdf)
	if end == nil {
		return carrier{}, bad
	}
	table, _ := strconv.Atoi(string(end[2]))
	if table > len(pdf) {
		return carrier{}, bad
	}
	var offsets []int
	for _, m := range objectOffset.FindAllSubmatch(pdf[table:], -1) {
		offset, _ := strconv.Atoi(string(m[1]))
		offsets = append(offsets, offset)
	}
	offsets = append(offsets, table)
	slices.Sort(offsets)
	if offsets[len(offsets)-1] != table {
		return carrier{}, bad
	}
	written := make(map[string]object)
	for i, offset := range offsets[:len(offsets)-1] {
		number, body, ok := bytes.Cut(pdf[offset:offsets[i+1]], []byte(" 0 obj\n"))
		body, closed := bytes.CutSuffix(body, []byte("\nendobj\n"))
		if !ok || !closed {
			return carrier{}, bad
		}
		dict, stream, isStream := bytes.Cut(body, []byte("\nstream\n"))
		o := object{dict: dict}
		if isStream {
			if o.stream, ok = bytes.CutSuffix(stream, []byte("\nendstream")); !ok {
				return carrier{}, bad
			}
		}
		written[string(number)] = o
	}

	c := carrier{header: pdf[:offsets[0]]}
	order := []string{string(end[1])}
	numbers := map[string]int{order[0]: 1}
	for i := 0; i < len(order); i++ {
		o, ok := written[order[i]]
		if !ok {
			return carrier{}, bad
		}
		o.dict = reference.ReplaceAllFunc(o.dict, func(ref []byte) []byte {
			number := strings.TrimSuffix(string(ref), " 0 R")
			if numbers[number] == 0 {
				order = append(order, number)
				numbers[number] = len(order)
			}
			return fmt.Appendf(nil, "%d 0 R", numbers[number])
		})
		c.objects = append(c.objects, o)
	}
	return c, nil
}

func (o object) append(out []byte, number int) []byte {
	out = fmt.Appendf(out, "%d 0 obj\n%s", number, o.dict)
	if o.stream != nil {
		out = fmt.Appendf(out, "\nstream\n%s\nendstream", o.stream)
	}
	return append(out, "\nendobj\n"...)
}

// table writes the carrier with a cross-reference table, as the PDF library does.
func (c carrier) table() []byte {
	out := bytes.Clone(c.header)
	var entries []byte
	for i, o := range c.objects {
		entries = fmt.Appendf(entries, "%010d 00000 n \n", len(out))
		out = o.append(out, i+1)
	}
	size := len(c.objects) + 1
	return fmt.Appendf(out, "xref\n0 %d\n0000000000 65535 f \n%strailer\n<<%s/Root 1 0 R/Size %d>>\nstartxref\n%d\n%%%%EOF\n",
		size, entries, fileID, size, len(out))
}

// streams writes the carrier with an object stream and a cross-reference stream.
// Both stay uncompressed, so that a mutation reaches what is in them.
func (c carrier) streams() []byte {
	out := bytes.Clone(c.header)
	packed := len(c.objects) + 1 // the number of the object stream
	var entries, index, dicts []byte
	entry := func(kind byte, field, last int) {
		entries = append(entries, kind, byte(field>>16), byte(field>>8), byte(field), byte(last>>8), byte(last))
	}
	entry(0, 0, 65535)
	count := 0
	for i, o := range c.objects {
		if o.stream != nil {
			entry(1, len(out), 0)
			out = o.append(out, i+1)
			continue
		}
		entry(2, packed, count)
		count++
		index = fmt.Appendf(index, "%d %d ", i+1, len(dicts))
		dicts = fmt.Appendf(dicts, "%s\n", o.dict)
	}
	entry(1, len(out), 0)
	out = object{
		dict:   fmt.Appendf(nil, "<</First %d/Length %d/N %d/Type/ObjStm>>", len(index), len(index)+len(dicts), count),
		stream: slices.Concat(index, dicts),
	}.append(out, packed)
	start := len(out)
	entry(1, start, 0)
	out = object{
		dict:   fmt.Appendf(nil, "<<%s/Length %d/Root 1 0 R/Size %d/Type/XRef/W[1 3 2]>>", fileID, len(entries), packed+2),
		stream: entries,
	}.append(out, packed+1)
	return fmt.Appendf(out, "startxref\n%d\n%%%%EOF\n", start)
}

// updated writes the carrier with an incremental update: a new, unused object and
// a second cross-reference section chained by /Prev.
func (c carrier) updated() []byte {
	out := c.table()
	previous := bytes.LastIndex(out, []byte("\nxref\n")) + 1
	number, offset := len(c.objects)+1, len(out)
	out = object{dict: []byte("<</Note(incremental update)>>")}.append(out, number)
	return fmt.Appendf(out, "xref\n%d 1\n%010d 00000 n \ntrailer\n<<%s/Prev %d/Root 1 0 R/Size %d>>\nstartxref\n%d\n%%%%EOF\n",
		number, offset, fileID, previous, number+1, len(out))
}
