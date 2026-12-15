package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

// mutations returns near-valid variants of a canonical bundle: each is one small,
// plausible tampering. They give the fuzzer starting points just across the
// accept/reject boundary of the decoder and the verifier.
func mutations(wire []byte) map[string][]byte {
	out := map[string][]byte{}
	replaceFirst := func(name string, re string, edit func([]byte) []byte) {
		r := regexp.MustCompile(re)
		loc := r.FindIndex(wire)
		if loc == nil {
			return
		}
		m := bytes.Clone(wire[:loc[0]])
		m = append(m, edit(wire[loc[0]:loc[1]])...)
		m = append(m, wire[loc[1]:]...)
		out[name] = m
	}
	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		i := len(b) / 2
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return b
	}
	replaceFirst("sig-flipped", `"sig":"[A-Za-z0-9+/=]+"`, flip)
	replaceFirst("notes-edited", `"notes":"[^"]*"`, func([]byte) []byte { return []byte(`"notes":"edited"`) })
	replaceFirst("version-2", `"v":1`, func([]byte) []byte { return []byte(`"v":2`) })
	replaceFirst("checkpoint-flipped", `"checkpoint":"[^"]+"`, flip)
	replaceFirst("window-widened", `"not_after":"20[0-9]{2}`, func(b []byte) []byte {
		return append(bytes.Clone(b[:len(b)-4]), "2099"...)
	})
	replaceFirst("tester-key-flipped", `"public_key":"[A-Za-z0-9+/=]+"`, flip)
	replaceFirst("domain-widened", `"domain":"\*\.example\.test"`, func([]byte) []byte { return []byte(`"domain":"*.test"`) })
	replaceFirst("org-id-changed", `"org_id":"example-org"`, func([]byte) []byte { return []byte(`"org_id":"example-orh"`) })
	replaceFirst("activity-added", `"activities":\["recon"\]`, func([]byte) []byte { return []byte(`"activities":["dos","recon"]`) })
	replaceFirst("signature-key-id", `"key_id":"signer-1"`, func([]byte) []byte { return []byte(`"key_id":"signer-9"`) })
	replaceFirst("proof-index", `"index":[0-9]+`, func(b []byte) []byte {
		n, _ := strconv.Atoi(string(b[len(`"index":`):]))
		return []byte(fmt.Sprintf(`"index":%d`, n+1))
	})
	out["trailing-newline"] = append(bytes.Clone(wire), '\n')
	out["duplicate-v"] = append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"v":1}`)...)
	out["unknown-member"] = append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"x":1}`)...)
	out["truncated"] = bytes.Clone(wire[:len(wire)/2])
	return out
}

func prettify(wire []byte) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, wire, "", "  "); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// pdfEdgeCases builds carriers that stress the structure checks of the extractor.
func pdfEdgeCases(pdf []byte) map[string][]byte {
	out := map[string][]byte{
		"startxref-only": []byte("%PDF-1.7\nstartxref\n9\n%%EOF"),
		"empty-xref":     []byte("%PDF-2.0\nxref\n0 1\n0000000000 65535 f \ntrailer<</Size 1/Root 1 0 R>>\nstartxref\n9\n%%EOF"),
		"header-only":    []byte("%PDF-2.0\n"),
	}
	for name, v := range pdfVariants(pdf) {
		out[name] = v
	}
	return out
}

// pdfVariants are derived from a finished carrier: xref and object streams written by
// the same library, and an incremental update appended by hand.
func pdfVariants(pdf []byte) map[string][]byte {
	out := map[string][]byte{}
	conf := model.NewDefaultConfiguration()
	conf.WriteXRefStream, conf.WriteObjectStream = true, true
	if ctx, err := api.ReadContext(context.Background(), bytes.NewReader(pdf), conf); err == nil {
		var buf bytes.Buffer
		if err := api.WriteContext(context.Background(), ctx, &buf); err == nil {
			out["objstm-xrefstm"] = buf.Bytes()
		}
	}
	// Incremental update: a new, unused object and a second cross-reference section chained by /Prev.
	if m := regexp.MustCompile(`startxref\s+([0-9]+)\s+%%EOF\s*$`).FindSubmatch(pdf); m != nil {
		prev := string(m[1])
		size := regexp.MustCompile(`/Size ([0-9]+)`).FindSubmatch(pdf)
		root := regexp.MustCompile(`/Root ([0-9]+ [0-9]+ R)`).FindSubmatch(pdf)
		if size != nil && root != nil {
			n, _ := strconv.Atoi(string(size[1]))
			update := bytes.Clone(pdf)
			if update[len(update)-1] != '\n' {
				update = append(update, '\n')
			}
			objOffset := len(update)
			update = append(update, []byte(fmt.Sprintf("%d 0 obj\n<</Note (incremental update)>>\nendobj\n", n))...)
			xrefOffset := len(update)
			update = append(update, []byte(fmt.Sprintf("xref\n%d 1\n%010d 00000 n \ntrailer\n<</Size %d/Root %s/Prev %s>>\nstartxref\n%d\n%%%%EOF\n",
				n, objOffset, n+1, root[1], prev, xrefOffset))...)
			out["incremental-update"] = update
		}
	}
	return out
}
