package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Consumers must handle every status and reason, so WIRE.md has to list them all.
func TestWireDocumentListsEveryStatusAndReason(t *testing.T) {
	source, err := os.ReadFile("verdict.go")
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(filepath.Join("..", "..", "docs", "WIRE.md"))
	if err != nil {
		t.Fatal(err)
	}
	codes := regexp.MustCompile(`(?m) (?:Status|Reason) += "([a-z_-]+)"$`).FindAllSubmatch(source, -1)
	if len(codes) < 40 {
		t.Fatalf("found only %d statuses and reasons in verdict.go", len(codes))
	}
	for _, code := range codes {
		if !bytes.Contains(document, []byte("\n| `"+string(code[1])+"` |")) {
			t.Errorf("docs/WIRE.md has no table row for %s", code[1])
		}
	}
}
