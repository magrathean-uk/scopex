package tlog

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
)

// A leaf is public and permanent, so a malformed one must never get in. Each
// case changes one thing in a genuine leaf.
func TestEntrySchemaRefusals(t *testing.T) {
	type cases map[string]func(*Entry)
	common := cases{
		"unknown type":            func(e *Entry) { e.Type = "org.rename" },
		"no type":                 func(e *Entry) { e.Type = "" },
		"no organisation":         func(e *Entry) { e.OrgID = "" },
		"malformed organisation":  func(e *Entry) { e.OrgID = "example org" },
		"organisation starts '.'": func(e *Entry) { e.OrgID = ".example" },
	}
	key := cases{
		"no key ID":              func(e *Entry) { e.KeyID = "" },
		"malformed key ID":       func(e *Entry) { e.KeyID = "signer/1" },
		"short public key":       func(e *Entry) { e.PublicKey = e.PublicKey[:31] },
		"key of small order":     func(e *Entry) { e.PublicKey = append([]byte{1}, make([]byte, 31)...) },
		"other algorithm":        func(e *Entry) { e.Alg = sig.WebAuthn },
		"unknown algorithm":      func(e *Entry) { e.Alg = "rsa" },
		"no assurance":           func(e *Entry) { e.Assurance = "" },
		"unknown assurance":      func(e *Entry) { e.Assurance = "root" },
		"control character":      func(e *Entry) { e.RoleTitle = "Head\nof IT" },
		"long role title":        func(e *Entry) { e.RoleTitle = strings.Repeat("x", 121) },
		"no enrolment time":      func(e *Entry) { e.AddedAt = time.Time{} },
		"enrolment time not UTC": func(e *Entry) { e.AddedAt = e.AddedAt.In(time.FixedZone("", 3600)) },
		"foreign domains":        func(e *Entry) { e.Domains = []string{"example.test"} },
		"foreign level":          func(e *Entry) { e.Level = Tenant },
		"foreign grant digest":   func(e *Entry) { e.GrantDigest = canon.Sum(nil) },
	}
	for name, tests := range map[string][]cases{
		"org-register": {common, {
			"no domains":            func(e *Entry) { e.Domains = nil },
			"domain not normalised": func(e *Entry) { e.Domains = []string{"Example.test"} },
			"domain twice":          func(e *Entry) { e.Domains = []string{"example.test", "example.test"} },
			"address as domain":     func(e *Entry) { e.Domains = []string{"192.0.2.1"} },
			"no evidence digest":    func(e *Entry) { e.EvidenceDigest = canon.Digest{} },
			"method above level":    func(e *Entry) { e.Method = DNS },
			"level above method":    func(e *Entry) { e.Level = Qualified },
			"unknown method":        func(e *Entry) { e.Method = "fax" },
			"foreign key ID":        func(e *Entry) { e.KeyID = "signer-1" },
			"foreign time":          func(e *Entry) { e.IssuedAt = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) },
		}},
		"key-add": {common, key, {
			"foreign revocation time": func(e *Entry) { e.RevokedAt = e.AddedAt },
		}},
		"key-revoke": {common, key, {
			"no revocation time":       func(e *Entry) { e.RevokedAt = time.Time{} },
			"revoked before enrolment": func(e *Entry) { e.RevokedAt = e.AddedAt.Add(-time.Nanosecond) },
		}},
		"grant-issue": {common, {
			"no grant digest":     func(e *Entry) { e.GrantDigest = canon.Digest{} },
			"no issue time":       func(e *Entry) { e.IssuedAt = time.Time{} },
			"no signers":          func(e *Entry) { e.SignerKeyIDs = nil },
			"signers not sorted":  func(e *Entry) { e.SignerKeyIDs = []string{"signer-2", "signer-1"} },
			"signer twice":        func(e *Entry) { e.SignerKeyIDs = []string{"signer-1", "signer-1"} },
			"malformed signer ID": func(e *Entry) { e.SignerKeyIDs = []string{"signer 1"} },
			"too many signers":    func(e *Entry) { e.SignerKeyIDs = strings.Split("abcdefghijklmnopq", "") },
			"foreign assurance":   func(e *Entry) { e.Assurance = IDPAdmin },
			"foreign revocation":  func(e *Entry) { e.RevokedAt = e.IssuedAt },
		}},
		"grant-revoke": {common, {
			"no grant digest":     func(e *Entry) { e.GrantDigest = canon.Digest{} },
			"no revocation time":  func(e *Entry) { e.RevokedAt = time.Time{} },
			"no signature":        func(e *Entry) { e.RevocationSignature = nil },
			"short signature":     func(e *Entry) { e.RevocationSignature.Signature = make([]byte, 63) },
			"signature of nobody": func(e *Entry) { e.RevocationSignature.KeyID = "" },
			"foreign issue time":  func(e *Entry) { e.IssuedAt = e.RevokedAt },
			"foreign signers":     func(e *Entry) { e.SignerKeyIDs = []string{"signer-1"} },
			"foreign role title":  func(e *Entry) { e.RoleTitle = "Security" },
		}},
	} {
		t.Run(name, func(t *testing.T) {
			// Leaves have not changed since the first version.
			leaf, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "v1", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			for _, group := range tests {
				for what, change := range group {
					entry, err := DecodeEntry(leaf)
					if err != nil {
						t.Fatalf("genuine leaf: %v", err)
					}
					change(&entry)
					if entry.Validate() == nil {
						t.Errorf("%s: Validate accepted it", what)
					}
					wire, err := canon.Marshal(entry)
					if err != nil {
						t.Fatalf("%s: %v", what, err)
					}
					if _, err := DecodeEntry(wire); err == nil {
						t.Errorf("%s: DecodeEntry accepted it", what)
					}
				}
			}
			for what, wire := range map[string][]byte{
				"trailing newline": append(bytes.Clone(leaf), '\n'),
				"leading space":    append([]byte{' '}, leaf...),
				"unknown member":   bytes.Replace(leaf, []byte("{"), []byte(`{"a":1,`), 1),
				"repeated member":  bytes.Replace(leaf, []byte("{"), []byte(`{"type":"org.register",`), 1),
				"empty member":     bytes.Replace(leaf, []byte(`,"type"`), []byte(`,"signer_key_ids":[],"type"`), 1),
				"nothing":          nil,
			} {
				if _, err := DecodeEntry(wire); err == nil {
					t.Errorf("%s: DecodeEntry accepted it", what)
				}
			}
		})
	}
}

// The log key signs the body, so a genuine signature must not carry a malformed
// one past the reader.
func TestCheckpointBodyRefusals(t *testing.T) {
	const origin = "log.example/test"
	private, public, err := GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	root, empty := canon.Sum([]byte("a tree")), canon.Sum(nil)
	const at = "scopex-timestamp 2026-12-05T12:00:00Z"
	for _, tc := range []struct {
		name  string
		lines []string
		good  bool
	}{
		{"plain", []string{origin, "7", encode(root[:]), at}, true},
		{"empty tree", []string{origin, "0", encode(empty[:]), at}, true},
		{"further extension", []string{origin, "7", encode(root[:]), "other-extension 1", at}, true},
		{"no timestamp", []string{origin, "7", encode(root[:])}, false},
		{"other extension only", []string{origin, "7", encode(root[:]), "other-extension 1"}, false},
		{"timestamp twice", []string{origin, "7", encode(root[:]), at, at}, false},
		{"timestamp not UTC", []string{origin, "7", encode(root[:]), "scopex-timestamp 2026-12-05T13:00:00+01:00"}, false},
		{"timestamp with needless digits", []string{origin, "7", encode(root[:]), "scopex-timestamp 2026-12-05T12:00:00.0Z"}, false},
		{"no time in timestamp", []string{origin, "7", encode(root[:]), "scopex-timestamp "}, false},
		{"zero timestamp", []string{origin, "7", encode(root[:]), "scopex-timestamp 0001-01-01T00:00:00Z"}, false},
		{"size with a leading zero", []string{origin, "07", encode(root[:]), at}, false},
		{"size with a sign", []string{origin, "+7", encode(root[:]), at}, false},
		{"negative size", []string{origin, "-7", encode(root[:]), at}, false},
		{"size beyond the limit", []string{origin, "4503599627370497", encode(root[:]), at}, false},
		{"no size", []string{origin, encode(root[:]), at, at}, false},
		{"root of another empty tree", []string{origin, "0", encode(root[:]), at}, false},
		{"short root", []string{origin, "7", encode(root[:31]), at}, false},
		{"root without padding", []string{origin, "7", strings.TrimRight(encode(root[:]), "="), at}, false},
		{"other origin", []string{"log.example/other", "7", encode(root[:]), at}, false},
		{"origin with a space", []string{"log example", "7", encode(root[:]), at}, false},
	} {
		signed, err := note.Sign(&note.Note{Text: strings.Join(tc.lines, "\n") + "\n"}, signer)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, err := VerifyCheckpoint(signed, origin, public); (err == nil) != tc.good {
			t.Errorf("%s: verification gives %v, want acceptance %t", tc.name, err, tc.good)
		}
		// Reading alone knows no expected origin.
		if _, err := ReadCheckpoint(signed); (err == nil) != (tc.good || tc.name == "other origin") {
			t.Errorf("%s: reading gives %v", tc.name, err)
		}
	}
}
