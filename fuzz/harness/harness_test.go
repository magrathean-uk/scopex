//go:build !fuzzbuild

package harness

import (
	"os"
	"path/filepath"
	"testing"
)

// The seed corpora are regression inputs: every seed must pass every oracle.
func TestSeeds(t *testing.T) {
	for target, run := range map[string]func([]byte){
		"bundle_decode_verify": BundleDecodeVerify,
		"pdfcarrier_extract":   PDFCarrierExtract,
		"extract":              Extract,
	} {
		files, err := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no seeds (%v)", target, err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(target+"/"+filepath.Base(file), func(t *testing.T) { run(data) })
		}
	}
}

// Regressions: every file under fuzz/regressions/<target>/ must pass (empty until a finding is fixed).
func TestRegressions(t *testing.T) {
	for target, run := range map[string]func([]byte){
		"bundle_decode_verify": BundleDecodeVerify,
		"pdfcarrier_extract":   PDFCarrierExtract,
		"extract":              Extract,
	} {
		files, _ := filepath.Glob(filepath.Join("..", "regressions", target, "*"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(target+"/"+filepath.Base(file), func(t *testing.T) { run(data) })
		}
	}
}

func BenchmarkSeeds(b *testing.B) {
	for target, run := range map[string]func([]byte){
		"bundle_decode_verify": BundleDecodeVerify,
		"pdfcarrier_extract":   PDFCarrierExtract,
		"extract":              Extract,
	} {
		files, _ := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(target+"/"+filepath.Base(file), func(b *testing.B) {
				for range b.N {
					run(data)
				}
			})
		}
	}
}

func FuzzBundleDecodeVerify(f *testing.F) { fuzz(f, "bundle_decode_verify", BundleDecodeVerify) }
func FuzzPDFCarrierExtract(f *testing.F)  { fuzz(f, "pdfcarrier_extract", PDFCarrierExtract) }
func FuzzExtract(f *testing.F)            { fuzz(f, "extract", Extract) }

func fuzz(f *testing.F, target string, run func([]byte)) {
	files, _ := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
	for _, file := range files {
		if data, err := os.ReadFile(file); err == nil {
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) { run(data) })
}
