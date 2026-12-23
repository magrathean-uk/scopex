//go:build fuzzbuild

package harness

import "testing"

// Entry points for go-118-fuzz-build (built with -tags fuzzbuild). That tool rewrites the
// "testing" import of this file to its own shim, whose F carries the raw libFuzzer input in
// Data. Using it directly, not f.Fuzz, keeps corpus files raw: a seed is a bundle or a PDF,
// not a go-fuzz-headers framed blob.

func FuzzBundleDecodeVerify(f *testing.F) { ensureSignalStacks(); BundleDecodeVerify(f.Data) }
func FuzzScopeMatch(f *testing.F)         { ensureSignalStacks(); ScopeMatch(f.Data) }
func FuzzPDFCarrierExtract(f *testing.F)  { ensureSignalStacks(); PDFCarrierExtract(f.Data) }
func FuzzExtract(f *testing.F)            { ensureSignalStacks(); Extract(f.Data) }
