package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// statusServer answers revocation queries from the log of the workspace, as
// scopexd does.
func statusServer(w workspace) *httptest.Server {
	w.t.Helper()
	key, err := os.ReadFile(w.path("log.key"))
	if err != nil {
		w.t.Fatal(err)
	}
	signer, err := logsign.New(testOrigin, strings.TrimSpace(string(key)))
	if err != nil {
		w.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/revocation-status", func(rw http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(rw, "unreadable query", http.StatusBadRequest)
			return
		}
		q, err := verify.DecodeRevocationQuery(raw)
		if err != nil {
			http.Error(rw, "invalid query", http.StatusBadRequest)
			return
		}
		db, err := openExisting(r.Context(), w.path("log.sqlite"))
		if err != nil {
			http.Error(rw, "no log", http.StatusInternalServerError)
			return
		}
		defer db.Close()
		status, err := evidence.Revocations{Store: db, Signer: signer}.LookupRevocations(r.Context(), q)
		if err != nil {
			http.Error(rw, "no status", http.StatusInternalServerError)
			return
		}
		body, err := canon.Marshal(status)
		if err != nil {
			http.Error(rw, "no answer", http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Write(body)
	})
	server := httptest.NewServer(mux)
	w.t.Cleanup(server.Close)
	return server
}

func TestVerifyAsksTheServer(t *testing.T) {
	w := newWorkspace(t)
	server := statusServer(w)
	check := func(want int, result string, extra ...string) string {
		t.Helper()
		var stderr string
		for _, input := range [][]string{
			{"bundle", "verify", "-bundle", w.path("bundle.json")}, {"pdf", "verify", w.path("letter.pdf")},
		} {
			args := append(input, "-target", testTarget, "-log-public-key", w.path("log.pub"))
			out, errOut := w.run(want, append(args, extra...)...)
			if out != result+"\n" {
				t.Errorf("%s: stdout %q, want %q; stderr %q", input[0], out, result, errOut)
			}
			stderr = errOut
		}
		return stderr
	}

	_, skipped, _ := strings.Cut(check(0, "valid", "-server-url", server.URL), "; not checked: ")
	for _, name := range []string{"tester", "activity", "witnesses"} {
		if !strings.Contains(skipped, name) {
			t.Errorf("standard error does not name the missing check %q: %q", name, skipped)
		}
	}
	if strings.Contains(skipped, "revocation") {
		t.Errorf("revocation was checked: %q", skipped)
	}
	// A signed answer takes the place of a fresh checkpoint.
	check(0, "valid", "-server-url", server.URL, "-max-checkpoint-age", "1ns")
	check(1, "unverifiable", "-max-checkpoint-age", "1ns")
	if errOut := check(1, "valid-with-warnings"); !strings.Contains(errOut, "not checked: ") || !strings.Contains(errOut, "revocation_unchecked") {
		t.Errorf("without a server: stderr %q", errOut)
	}

	g, err := loadGrant(w.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	w.run(0, "grant", "revoke", "-db", w.path("log.sqlite"), "-grant-id", g.GrantID, "-key-id", "key-1", "-key", w.path("signer.key"))
	w.run(0, "log", "checkpoint", "-db", w.path("log.sqlite"), "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("new.note"))
	check(1, "revoked", "-server-url", server.URL)

	server.Close()
	if errOut := check(1, "valid-with-warnings", "-server-url", server.URL); !strings.Contains(errOut, "revocation (the server could not be reached)") {
		t.Errorf("without an answer: stderr %q", errOut)
	}
}

// The log key must not sign "not revoked" from a copy of the database that is
// older than the record beside it, because a revocation may be missing there.
func TestVerifyRefusesAnOlderDatabase(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	old := w.read("log.sqlite")
	check := func(want int, result string) (stderr string) {
		t.Helper()
		for _, input := range [][]string{
			{"bundle", "verify", "-bundle", w.path("bundle.json")}, {"pdf", "verify", w.path("letter.pdf")},
		} {
			out, errOut := w.run(want, append(input, "-target", testTarget, "-log-public-key", w.path("log.pub"),
				"-db", db, "-log-key", w.path("log.key"))...)
			if out != result {
				t.Errorf("%s: stdout %q, want %q; stderr %q", input[0], out, result, errOut)
			}
			stderr = errOut
		}
		return stderr
	}
	check(0, "valid\n")
	g, err := loadGrant(w.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	w.run(0, "grant", "revoke", "-db", db, "-grant-id", g.GrantID, "-key-id", "key-1", "-key", w.path("signer.key"))
	w.run(0, "log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("new.note"))
	check(1, "revoked\n")

	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(db, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if errOut := check(2, ""); !strings.Contains(errOut, "restore the newest database") {
		t.Errorf("older database: stderr %q", errOut)
	}
}

func TestVerifyWitnessFlags(t *testing.T) {
	w := newWorkspace(t)
	const name = "witness.example.test"
	encoded := append([]byte{4}, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)...)
	id := sha256.Sum256(append([]byte(name+"\n"), encoded...))
	key := fmt.Sprintf("%s+%x+%s", name, id[:4], base64.StdEncoding.EncodeToString(encoded))

	args := []string{"bundle", "verify", "-bundle", w.path("bundle.json"), "-target", testTarget, "-log-public-key", w.path("log.pub")}
	if out, errOut := w.run(1, append(args, "-witness-key", key)...); out != "unverifiable\n" || !strings.Contains(errOut, "witness_quorum_unmet") {
		t.Errorf("checkpoint without the witness: stdout %q, stderr %q", out, errOut)
	}
	for _, extra := range [][]string{
		{"-witness-quorum", "1"}, {"-witness-key", key, "-witness-quorum", "2"}, {"-witness-key", key, "-witness-quorum", "-1"},
		{"-witness-key", w.path("witness.pub")}, {"-witness-key", ""},
		{"-server-url", "https://scopex.example.test/path"}, {"-server-url", "https://scopex.example.test", "-db", w.path("log.sqlite")},
	} {
		if out, errOut := w.run(2, append(args, extra...)...); out != "" || errOut == "" {
			t.Errorf("%q: stdout %q, stderr %q", extra, out, errOut)
		}
	}
}

func TestVerifyRequiresUserVerification(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{{nil, true}, {[]string{"-require-user-verification=false"}, false}} {
		f := flags("bundle verify")
		v := newVerifyFlags(f)
		if err := f.Parse(append(tc.args, "-target", testTarget)); err != nil {
			t.Fatal(err)
		}
		policy, _, done, err := v.policy(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		done()
		if policy.WebAuthn.RequireUserVerification != tc.want {
			t.Errorf("%q: user verification required: %t", tc.args, !tc.want)
		}
	}
}

func TestPDFBuildChecksTheBundle(t *testing.T) {
	w := newWorkspace(t)
	w.keygen("log", "same-name", "-origin", testOrigin)
	wire, err := os.ReadFile(w.path("bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(wire, []byte("soc@example.test"), []byte("abc@example.test"), 1)
	if bytes.Equal(tampered, wire) {
		t.Fatal("failed to change the bundle")
	}
	w.write("tampered.json", string(tampered))
	for i, tc := range []struct {
		bundle string
		args   []string
		code   int
		stderr string
	}{
		{"bundle.json", nil, 0, "bundle not verified"},
		{"tampered.json", nil, 0, "bundle not verified"},
		{"bundle.json", []string{"-log-public-key", w.path("log.pub")}, 0, "bundle verified"},
		{"tampered.json", []string{"-log-public-key", w.path("log.pub")}, 2, "signature_invalid"},
		{"bundle.json", []string{"-log-public-key", w.path("same-name.pub")}, 2, "checkpoint_invalid"},
		{"bundle.json", []string{"-log-public-key", ""}, 2, "needs a value"},
		{"bundle.json", []string{"-origin", testOrigin}, 2, "need --log-public-key"},
	} {
		out := w.path(fmt.Sprintf("letter-%d.pdf", i))
		stdout, stderr := w.run(tc.code, append([]string{"pdf", "build", "-bundle", w.path(tc.bundle), "-out", out}, tc.args...)...)
		if !strings.Contains(stderr, tc.stderr) || (tc.code == 0) != (stdout == "PDF built\n") {
			t.Errorf("%s %q: stdout %q, stderr %q", tc.bundle, tc.args, stdout, stderr)
		}
		if written := !available(out); written != (tc.code == 0) {
			t.Errorf("%s %q: PDF written: %t", tc.bundle, tc.args, written)
		}
	}

	out := w.path("server.pdf")
	stdout, stderr := w.run(0, "--json", "pdf", "build", w.path("bundle.json"), "-out", out,
		"-log-public-key", w.path("log.pub"), "-server-url", "https://scopex.example.test")
	if !strings.Contains(stdout, `"bundle_verified":true`) || stderr != "" {
		t.Errorf("--json: stdout %q, stderr %q", stdout, stderr)
	}
	pdf, err := os.ReadFile(out)
	if err != nil || !bytes.Contains(pdf, fmt.Appendf(nil, "%x", "https://scopex.example.test")) ||
		!bytes.Contains(pdf, fmt.Appendf(nil, "%x", "https://scopex.example.test/verify")) {
		t.Errorf("the letter must name the server and its page to check the letter on: %v", err)
	}
}
