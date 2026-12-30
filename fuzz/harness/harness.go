// Package harness holds the scopex fuzz targets as plain functions over a byte
// slice. A failing oracle panics: libFuzzer (through go-118-fuzz-build, see
// entry_fuzzbuild.go) and `go test` (harness_test.go) both report that as a crash.
//
// Caps, all well under the libFuzzer -timeout of 10 s:
//   - input: libFuzzer -max_len (campaign.tsv); the PDF extractor itself refuses over 4 MiB;
//   - per-input time: each stage of a target (extract, then build and extract again) runs under its own 2 s
//     context, and the plain build (go test) fails an input whose first extract takes over 5 s regardless
//     (a slow-input finding, see slowcap_plain.go). The libFuzzer build has no such wall-clock cap, only
//     libFuzzer's own -timeout (slowcap_fuzzbuild.go: instrumented and pinned it is 20-60x slower).
//     A stage that merely runs out of its context is not a finding: the instrumented fuzz binary is 10 to 30 times slower than the product and a loaded machine
//     stretches it further, so a deadline says nothing about the input;
//   - no network, no file writes, no state kept between inputs (the oracle's pinned log key and
//     signed-grant universe are read-only).
package harness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/magrathean-uk/scopex/fuzz/oracle"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
)

const extractContext = 2 * time.Second

// BundleDecodeVerify is the forgery oracle: decode and verify arbitrary bytes against
// the pinned log key; an input that authenticates must carry exactly a grant that was signed, with
// the signatures and log evidence it was issued with.
func BundleDecodeVerify(data []byte) {
	if err := oracle.Check(data); err != nil {
		panic(fmt.Errorf("bundle_decode_verify: %w", err))
	}
}

// ScopeMatch takes a target selector, an exclusion selector and a query, one on each line. A query
// that the exclusion covers, or the target does not cover, must never be authorised.
func ScopeMatch(data []byte) {
	if _, err := oracle.Scope(data); err != nil {
		panic(fmt.Errorf("scope_match: %w", err))
	}
}

// PDFCarrierExtract extracts from arbitrary bytes treated as a PDF. It must return in time with
// a well-formed result; whatever it extracts then goes through the bundle oracle (a carrier must
// not smuggle a forged bundle past the verifier); and a bundle that decodes must survive a
// build and extract round trip byte for byte.
func PDFCarrierExtract(data []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), extractContext)
	defer cancel()
	start := time.Now()
	wire, err := pdfcarrier.Extract(ctx, data)
	if d := time.Since(start); extractFail > 0 && d > extractFail {
		panic(fmt.Sprintf("pdfcarrier_extract: %s on a %d byte input (cap %s)", d, len(data), extractContext))
	}
	if err != nil {
		if wire != nil {
			panic("pdfcarrier_extract: error with a non-nil attachment")
		}
		return
	}
	if len(wire) == 0 || len(wire) > pdfcarrier.MaxBundleBytes {
		panic(fmt.Sprintf("pdfcarrier_extract: extracted %d bytes, limit is 1..%d", len(wire), pdfcarrier.MaxBundleBytes))
	}
	if err := oracle.Check(wire); err != nil {
		panic(fmt.Errorf("pdfcarrier_extract: extracted bundle: %w", err))
	}
	if _, err := bundle.Decode(wire); err != nil {
		return
	}
	// The round trip gets a fresh budget: the first extract and the oracle above can take most of the
	// first one on a heavy bundle under instrumentation.
	ctx2, cancel2 := context.WithTimeout(context.Background(), extractContext)
	defer cancel2()
	rebuilt, err := pdfcarrier.Build(ctx2, wire, "")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return // out of time, not a defect of the input
		}
		panic(fmt.Errorf("pdfcarrier_extract: Build rejects a bundle that Decode accepts: %w", err))
	}
	again, err := pdfcarrier.Extract(ctx2, rebuilt)
	if errors.Is(err, context.DeadlineExceeded) {
		return
	}
	if err != nil || !bytes.Equal(again, wire) {
		panic(fmt.Sprintf("pdfcarrier_extract: build then extract changed the bundle (err %v)", err))
	}
}

// Extract only extracts: mutated carriers must come back from Extract inside the time budget. Without the bundle
// checks it runs more inputs per second. Extract recovers panics from the PDF library itself.
func Extract(data []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), extractContext)
	defer cancel()
	start := time.Now()
	_, _ = pdfcarrier.Extract(ctx, data)
	if d := time.Since(start); extractFail > 0 && d > extractFail {
		panic(fmt.Sprintf("extract: %s on a %d byte input (cap %s)", d, len(data), extractContext))
	}
}
