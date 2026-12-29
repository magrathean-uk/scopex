package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func document(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Somebody who writes a client signs the texts that the documents name, so a
// wrong one there gives proofs that no server accepts.
func TestDocumentsNameTheSignedTexts(t *testing.T) {
	one := []byte{1}
	for _, tc := range []struct {
		document, row string
		message       []byte
	}{
		{"API.md", "| `POST /v1/testers` |", sig.SignUpMessage(fakeOrigin, one, one)},
		{"API.md", "| `POST /v1/org/keys/ed25519` |", sig.EnrolmentMessage(fakeOrigin, "org", one, one)},
		{"WIRE.md", "A tester proves possession", verify.TesterMessage(verify.TesterNonce{}, fakeOrigin, canon.Digest{}, issuedTarget)},
	} {
		prefix, _, ok := bytes.Cut(tc.message, []byte{0})
		if !ok {
			t.Fatalf("%s: the message has no prefix", tc.row)
		}
		_, line, found := strings.Cut(document(t, tc.document), "\n"+tc.row)
		line, _, _ = strings.Cut(line, "\n")
		if !found || !strings.Contains(line, "over the text `"+string(prefix)+"`") && !strings.Contains(line, "over `"+string(prefix)+"`") {
			t.Errorf("%s, %s: does not name the text %q", tc.document, tc.row, prefix)
		}
	}
}

// API.md and WIRE.md give 4,096 bytes as the longest target of a request.
func TestVerifyTargetLimit(t *testing.T) {
	const limit = 4096
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	private := generateSigner(t)
	digest, err := x.grant.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for size, want := range map[int]int{limit: http.StatusOK, limit + 1: http.StatusBadRequest} {
		// The last letter takes two bytes, so characters and bytes differ. Another
		// key signs the proof: the verdict refuses it, but the request is read.
		target := "https://" + issuedTarget + "/"
		target += strings.Repeat("a", size-len(target)-2) + "é"
		nonce := decodeValue[struct {
			Nonce   verify.TesterNonce `json:"nonce"`
			Expires string             `json:"expires_at"`
		}](t, expect(t, f.call(http.MethodGet, "/v1/verify/nonce", nil, nil, nil), http.StatusOK)).Nonce
		w := f.call(http.MethodPost, "/v1/verify", map[string]any{"bundle": jsontext.Value(x.raw), "target": target, "activity": "recon",
			"tester_proof": testerResponse{Nonce: nonce[:], Signature: ed25519.Sign(private, verify.TesterMessage(nonce, fakeOrigin, digest, target))}}, nil, nil)
		if w.Code != want {
			t.Errorf("%d bytes: HTTP %d %s, want %d", len(target), w.Code, w.Body, want)
		}
	}
	for _, name := range []string{"API.md", "WIRE.md"} {
		if !strings.Contains(document(t, name), "4,096 bytes") {
			t.Errorf("%s does not give the limit", name)
		}
	}
}
