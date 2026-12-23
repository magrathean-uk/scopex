package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// Consumers must handle every status and reason, so WIRE.md has to list them
// all, with the reasons in the order of the checks. Reasons feeds the schema of
// the MCP server and must not miss one either.
func TestWireDocumentListsEveryStatusAndReason(t *testing.T) {
	source, err := os.ReadFile("verdict.go")
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(filepath.Join("..", "..", "docs", "WIRE.md"))
	if err != nil {
		t.Fatal(err)
	}
	codes := regexp.MustCompile(`(?m) (Status|Reason) += "([a-z_-]+)"$`).FindAllSubmatch(source, -1)
	if len(codes) < 50 {
		t.Fatalf("found only %d statuses and reasons in verdict.go", len(codes))
	}
	var declared []Reason
	previous := -1
	for _, code := range codes {
		row := bytes.Index(document, []byte("\n| `"+string(code[2])+"` |"))
		if row < 0 {
			t.Errorf("docs/WIRE.md has no table row for %s", code[2])
		}
		if string(code[1]) != "Reason" {
			continue
		}
		declared = append(declared, Reason(code[2]))
		if row >= 0 && row < previous {
			t.Errorf("docs/WIRE.md lists %s too early", code[2])
		}
		previous = max(previous, row)
	}
	if !slices.Equal(Reasons(), declared) {
		t.Errorf("Reasons returns %v, verdict.go declares %v", Reasons(), declared)
	}
}
