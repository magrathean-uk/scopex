package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
)

const (
	testOrigin   = "log.example.test"
	testEvidence = "synthetic organisation identity evidence"
	testTarget   = "ok.example.test"
)

// workspace is a folder with keys, a log and one issued grant.
type workspace struct {
	t   *testing.T
	dir string
}

func (w workspace) path(name string) string { return filepath.Join(w.dir, name) }

func (w workspace) write(name, data string) string {
	w.t.Helper()
	if err := os.WriteFile(w.path(name), []byte(data), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return w.path(name)
}

func (w workspace) run(want int, args ...string) (stdout, stderr string) {
	w.t.Helper()
	code, stdout, stderr := runCLI(args...)
	if code != want {
		w.t.Fatalf("scopex %v: exit %d, want %d; stdout %q, stderr %q", args, code, want, stdout, stderr)
	}
	return stdout, stderr
}

func (w workspace) keygen(kind, name string, extra ...string) {
	w.t.Helper()
	w.run(0, append([]string{"keygen", kind, "-private", w.path(name + ".key"), "-public", w.path(name + ".pub")}, extra...)...)
}

func (w workspace) newGrant(name string, extra ...string) (stderr string) {
	w.t.Helper()
	_, stderr = w.run(0, append([]string{"grant", "new", "-origin", testOrigin, "-org", "demo", "-domains", "example.test",
		"-tester-name", "Example Tester", "-tester-key", w.path("tester.pub"), "-target", "*.example.test",
		"-activities", "recon", "-contact", "soc@example.test", "-out", w.path(name)}, extra...)...)
	return stderr
}

func (w workspace) issue(want int, grant, signature, out string, extra ...string) (stderr string) {
	w.t.Helper()
	_, stderr = w.run(want, append([]string{"grant", "issue", "-db", w.path("log.sqlite"), "-grant", w.path(grant),
		"-signature", w.path(signature), "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path(out)}, extra...)...)
	return stderr
}

func newWorkspace(t *testing.T) workspace {
	t.Helper()
	w := workspace{t: t, dir: t.TempDir()}
	db := w.path("log.sqlite")
	w.keygen("signer", "signer")
	w.keygen("tester", "tester")
	w.keygen("log", "log", "-origin", testOrigin)
	w.run(0, "org", "add", "-create", "-db", db, "-org", "demo", "-domains", "example.test", "-evidence", w.write("evidence", testEvidence))
	w.run(0, "key", "add", "-db", db, "-org", "demo", "-key-id", "key-1", "-public", w.path("signer.pub"), "-assurance", "idp-admin")
	w.run(0, "log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("old.note"))
	now := time.Now().UTC()
	w.newGrant("grant.json", "-not-before", now.Format(time.RFC3339), "-not-after", now.Add(72*time.Hour).Format(time.RFC3339))
	w.run(0, "grant", "sign", "-grant", w.path("grant.json"), "-key", w.path("signer.key"), "-key-id", "key-1", "-out", w.path("grant.sig"))
	w.issue(0, "grant.json", "grant.sig", "bundle.json")
	return w
}

// letter builds the letter of the issued grant, for the tests that read it.
func (w workspace) letter() string {
	w.t.Helper()
	path := w.path("letter.pdf")
	w.run(0, "pdf", "build", "-bundle", w.path("bundle.json"), "-out", path)
	return path
}

type stubResolver []string

func (s stubResolver) LookupTXT(context.Context, string) ([]string, error) { return s, nil }

func TestVerifyCommandsOfferTheSameFlags(t *testing.T) {
	offered := func(name, input string) string {
		_, out, _ := runCLI(append(strings.Fields(name), "-h")...)
		_, out, _ = strings.Cut(out, "\nFlags:\n")
		out, _, _ = strings.Cut(out, "\nOutput:\n")
		_, rest, ok := strings.Cut(out, "  -"+input+" file\n")
		if !ok {
			t.Fatalf("%s help lacks -%s", name, input)
		}
		before, _, _ := strings.Cut(out, "  -"+input+" file\n")
		var names []string
		for _, line := range strings.Split(before+rest, "\n") {
			if strings.HasPrefix(line, "  -") {
				names = append(names, line)
			}
		}
		return strings.Join(names, "\n")
	}
	fromBundle, fromPDF := offered("bundle verify", "bundle"), offered("pdf verify", "pdf")
	if fromBundle != fromPDF || !strings.Contains(fromPDF, "-tester-key") {
		t.Fatalf("verification flags differ:\n%s\n---\n%s", fromBundle, fromPDF)
	}
}

func TestVerifyUsageErrors(t *testing.T) {
	type usageCase struct {
		args []string
		want string
	}
	good := []string{"-target", testTarget}
	cases := []usageCase{
		{nil, "flag -target is required"},
		{append(good, "-minimum-signers", "-1"), "flag -minimum-signers must be between 0 and 16"},
		{append(good, "-minimum-signers", "17"), "flag -minimum-signers must be between 0 and 16"},
		{append(good, "-max-checkpoint-age", "-1s"), "flag -max-checkpoint-age must not be negative"},
		{append(good, "-allowed-origin", "https://example.test", "-allowed-origin", ""), "flag -allowed-origin needs a value"},
	}
	for _, name := range []string{"target", "at", "activity", "tester-key", "log-public-key", "origin", "db", "log-key", "rp-id", "allowed-origin"} {
		cases = append(cases, usageCase{append(good, "-"+name, ""), "flag -" + name + " needs a value"})
	}
	for _, command := range []string{"bundle verify", "pdf verify"} {
		for _, tc := range cases {
			code, out, errOut := runCLI(append(strings.Fields(command), tc.args...)...)
			want := "scopex " + command + ": " + tc.want + "; run 'scopex " + command + " -h' for usage\n"
			if code != 2 || out != "" || errOut != want {
				t.Errorf("%s %q: exit %d, stdout %q, stderr %q", command, tc.args, code, out, errOut)
			}
		}
	}
}

func TestVerifyBundleAndLetter(t *testing.T) {
	w := newWorkspace(t)
	letter := w.letter()
	w.keygen("log", "same-name", "-origin", testOrigin)
	damaged := w.write("damaged.pub", testOrigin+"+00000000+AAAA\n")
	public, err := os.ReadFile(w.path("signer.pub"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(public)))
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(raw)
	listed := stubResolver{"scopex-key=" + base64.StdEncoding.EncodeToString(fingerprint[:])}
	system := dnsResolver
	t.Cleanup(func() { dnsResolver = system })

	trust := []string{"-log-public-key", w.path("log.pub")}
	online := append(slices.Clone(trust), "-db", w.path("log.sqlite"), "-log-key", w.path("log.key"))
	with := func(args []string, more ...string) []string { return append(slices.Clone(args), more...) }
	twoDaysOn := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	for _, tc := range []struct {
		name     string
		args     []string
		dns      stubResolver
		code     int
		stdout   string
		stderr   string
		unwanted string
	}{
		{"no revocation source", trust, nil, 1, "valid-with-warnings\n", "revocation_unchecked", ""},
		{"two days old", with(trust, "-at", twoDaysOn), nil, 1, "unverifiable\n", "checkpoint_stale", ""},
		{"tester proof", with(online, "-tester-key", w.path("tester.key")), nil, 0, "valid\n", "", "tester_unbound"},
		{"somebody else", with(trust, "-tester-key", w.path("signer.key")), nil, 1, "invalid\n", "tester_proof_invalid", ""},
		{"no proof", with(trust, "-require-tester"), nil, 1, "tester-unbound\n", "tester_proof_required", ""},
		{"signed status", online, nil, 0, "valid\n", "tester_unbound", "revocation_"},
		{"unsigned status", with(trust, "-db", w.path("log.sqlite")), nil, 1, "valid-with-warnings\n", "revocation_unverified", ""},
		{"key not in DNS", with(online, "-dns-check"), nil, 1, "valid-with-warnings\n", "identity_operator_attested", ""},
		{"key in DNS", with(online, "-dns-check"), listed, 0, "valid\n", "", "identity_operator_attested"},
		{"DNS check off", with(online, "-dns-check=false"), nil, 0, "valid\n", "identity_operator_attested", ""},
		{"right origin", with(online, "-origin", testOrigin), nil, 0, "valid\n", "", ""},
		{"wrong origin", with(trust, "-origin", localOrigin), nil, 2, "", "--origin differs", ""},
		{"damaged key", []string{"-log-public-key", damaged}, nil, 2, "", "usable log public key", ""},
		{"private key as public", []string{"-log-public-key", w.path("log.key")}, nil, 2, "", "usable log public key", ""},
		{"another key of that name", []string{"-log-public-key", w.path("same-name.pub")}, nil, 1, "invalid\n", "checkpoint_invalid", ""},
		{"no key", nil, nil, 1, "unverifiable\n", "log_trust_missing", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dnsResolver = tc.dns
			for _, input := range [][]string{
				{"bundle", "verify", "-bundle", w.path("bundle.json")}, {"pdf", "verify", letter},
			} {
				args := append(append(input, "-target", testTarget), tc.args...)
				code, out, errOut := runCLI(args...)
				if code != tc.code || out != tc.stdout || !strings.Contains(errOut, tc.stderr) ||
					(tc.unwanted != "" && strings.Contains(errOut, tc.unwanted)) || strings.Count(errOut, "\n") != 1 {
					t.Errorf("%s: exit %d, stdout %q, stderr %q", input[0], code, out, errOut)
				}
				if tc.code != 2 {
					if _, out, errOut := runCLI(append([]string{"--json"}, args...)...); errOut != "" || !strings.HasPrefix(out, "{") {
						t.Errorf("%s --json: stdout %q, stderr %q", input[0], out, errOut)
					}
				}
			}
		})
	}
}

func TestLogVerifyConsistencyTrust(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	w.run(0, "log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("new.note"))
	w.run(0, "log", "prove", "-db", db, "-from", "2", "-to", "3", "-out", w.path("proof.json"))
	check := []string{"log", "verify-consistency", "-old", w.path("old.note"), "-new", w.path("new.note"), "-proof", w.path("proof.json")}
	if out, _ := w.run(0, append(check, "-log-public-key", w.path("log.pub"))...); out != "valid\n" {
		t.Errorf("origin from the key: %q", out)
	}
	for _, args := range [][]string{
		{"-log-public-key", w.path("log.pub"), "-origin", localOrigin},
		{"-log-public-key", w.path("log.pub"), "-origin", ""},
		{"-log-public-key", w.path("tester.pub")},
	} {
		if out, errOut := w.run(2, append(check, args...)...); out != "" || errOut == "" {
			t.Errorf("%q: stdout %q, stderr %q", args, out, errOut)
		}
	}
}

func TestIssueLeavesIdentityEvidenceOut(t *testing.T) {
	w := newWorkspace(t)
	w.issue(0, "grant.json", "grant.sig", "disclosed.json", "-include-identity-evidence")
	for name, want := range map[string]string{"bundle.json": "", "disclosed.json": testEvidence} {
		data, err := os.ReadFile(w.path(name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := bundle.Decode(data)
		if err != nil || string(b.IdentityEvidence) != want || (want == "" && bytes.Contains(data, []byte("identity_evidence"))) {
			t.Errorf("%s: identity evidence %q, error %v", name, b.IdentityEvidence, err)
		}
	}
}

func TestIssueRefusesEndedWindow(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	w.keygen("signer", "early")
	w.run(0, "key", "add", "-db", db, "-org", "demo", "-key-id", "key-2", "-public", w.path("early.pub"),
		"-assurance", "idp-admin", "-at", ago(3*time.Hour))
	const ended = "already ended"
	if errOut := w.newGrant("ended.json", "-issued-at", ago(2*time.Hour), "-not-before", ago(2*time.Hour), "-not-after", ago(time.Hour)); !strings.Contains(errOut, ended) {
		t.Errorf("grant new: stderr %q", errOut)
	}
	if _, errOut := w.run(0, "grant", "sign", "-grant", w.path("ended.json"), "-key", w.path("early.key"),
		"-key-id", "key-2", "-out", w.path("ended.sig")); !strings.Contains(errOut, ended) {
		t.Errorf("grant sign: stderr %q", errOut)
	}
	if errOut := w.issue(2, "ended.json", "ended.sig", "refused.json"); !strings.Contains(errOut, ended) {
		t.Errorf("grant issue: stderr %q", errOut)
	}

	// Record the same grant directly, as if the bundle write had failed while
	// the window was still open. The rerun must then give the bundle.
	g, err := loadGrant(w.path("ended.json"))
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := readSignatures([]string{w.path("ended.sig")})
	if err != nil {
		t.Fatal(err)
	}
	log, err := openExisting(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	err = log.Update(t.Context(), func(tx store.Writer) error {
		_, err := tx.IssueGrant(g, signatures, sig.WebAuthnPolicy{})
		return err
	})
	if closeErr := log.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	w.issue(0, "ended.json", "ended.sig", "rerun.json")
}

func TestKeyAddAssurance(t *testing.T) {
	w := newWorkspace(t)
	w.keygen("signer", "member")
	add := []string{"key", "add", "-db", w.path("log.sqlite"), "-org", "demo", "-key-id", "key-2", "-public", w.path("member.pub")}
	if _, errOut := w.run(2, append(add, "-assurance", "SECRETVALUE")...); !strings.Contains(errOut, "flag -assurance must be idp-admin, idp-member or domain-control") ||
		strings.Contains(errOut, "SECRETVALUE") {
		t.Errorf("unknown level: stderr %q", errOut)
	}
	if _, errOut := w.run(0, add...); !strings.Contains(errOut, "idp-member") || !strings.Contains(errOut, "valid-with-warnings") {
		t.Errorf("default level: stderr %q", errOut)
	}
}

func TestDatabaseCreationIsVisible(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	db := w.path("log.sqlite")
	w.keygen("log", "log")
	add := []string{"org", "add", "-db", db, "-evidence", w.write("evidence", testEvidence)}
	first := []string{"-org", "demo", "-domains", "example.test"}
	w.run(2, "log", "checkpoint", "-db", db, "-log-key", w.path("log.key"))
	w.run(2, append(add, first...)...)
	files, err := os.ReadDir(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !available(db) || len(files) != 3 {
		t.Fatalf("a command without -create left something behind: %v", files)
	}
	const created = "new database created: "
	if _, errOut := w.run(0, append(append(add, "-create"), first...)...); !strings.HasPrefix(errOut, created+db+"\n") {
		t.Errorf("first organisation: stderr %q", errOut)
	}
	second := []string{"-org", "other", "-domains", "other.test"}
	w.run(2, append(append(add, "-create"), second...)...)
	if _, errOut := w.run(0, append(add, second...)...); strings.Contains(errOut, created) || !strings.Contains(errOut, "log checkpoint") {
		t.Errorf("second organisation: stderr %q", errOut)
	}
}
