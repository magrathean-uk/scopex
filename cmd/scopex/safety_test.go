package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func replace[T any](t *testing.T, variable *T, value T) {
	t.Helper()
	old := *variable
	*variable = value
	t.Cleanup(func() { *variable = old })
}

func (w workspace) read(name string) []byte {
	w.t.Helper()
	data, err := os.ReadFile(w.path(name))
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w workspace) names() []string {
	w.t.Helper()
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// log runs fn on the workspace's log, as another program would.
func (w workspace) log(fn func(store.Writer) error) {
	w.t.Helper()
	db, err := openExisting(w.t.Context(), w.path("log.sqlite"))
	if err != nil {
		w.t.Fatal(err)
	}
	if err := errors.Join(db.Update(w.t.Context(), fn), db.Close()); err != nil {
		w.t.Fatal(err)
	}
}

func (w workspace) leaves() (count int64) {
	w.t.Helper()
	w.log(func(r store.Writer) (err error) {
		count, err = r.LeafCount()
		return err
	})
	return count
}

func (w workspace) latest() (cp store.Checkpoint) {
	w.t.Helper()
	w.log(func(r store.Writer) (err error) {
		cp, err = r.LatestCheckpoint()
		return err
	})
	return cp
}

func (w workspace) sign(grant, out string) {
	w.t.Helper()
	w.run(0, "grant", "sign", "-grant", w.path(grant), "-key", w.path("signer.key"), "-key-id", "key-1", "-out", w.path(out))
}

func (w workspace) openGrant(name string, extra ...string) {
	w.t.Helper()
	now := time.Now().UTC()
	w.newGrant(name, append([]string{"-not-before", now.Format(time.RFC3339), "-not-after", now.Add(time.Hour).Format(time.RFC3339)}, extra...)...)
}

func TestOutputsNeverReplaceAFile(t *testing.T) {
	w := newWorkspace(t)
	const content = "the only copy"
	taken := w.write("taken", content)
	missing := filepath.Join(w.dir, "missing", "file")
	leaves, names := w.leaves(), w.names()
	now := time.Now().UTC()
	log := []string{"-db", w.path("log.sqlite"), "-log-key", w.path("log.key"), "-origin", testOrigin}
	for _, command := range [][]string{
		{"keygen", "signer", "-public", w.path("new"), "-private"},
		{"keygen", "log", "-private", w.path("new"), "-public"},
		{"grant", "new", "-org", "demo", "-domains", "example.test", "-tester-name", "Example Tester", "-tester-key", w.path("tester.pub"),
			"-target", testTarget, "-activities", "recon", "-contact", "soc@example.test", "-not-before", now.Format(time.RFC3339),
			"-not-after", now.Add(time.Hour).Format(time.RFC3339), "-out"},
		{"grant", "sign", "-grant", w.path("grant.json"), "-key", w.path("signer.key"), "-key-id", "key-1", "-out"},
		{"grant", "sign-revocation", "-grant", w.path("grant.json"), "-key", w.path("signer.key"), "-key-id", "key-1", "-out"},
		append(append([]string{"grant", "issue"}, log...), "-grant", w.path("grant.json"), "-signature", w.path("grant.sig"), "-out"),
		append(append([]string{"log", "checkpoint"}, log...), "-refresh", "-out"),
		{"log", "prove", "-db", w.path("log.sqlite"), "-from", "2", "-out"},
	} {
		for _, path := range []string{taken, missing} {
			_, errOut := w.run(2, append(slices.Clone(command), path)...)
			if !strings.Contains(errOut, "flag "+command[len(command)-1]+" names a") || strings.Contains(errOut, w.dir) {
				t.Errorf("%s %s: stderr %q", command[0], command[1], errOut)
			}
		}
	}
	if string(w.read("taken")) != content {
		t.Error("an existing file was changed")
	}
	if w.leaves() != leaves || !slices.Equal(w.names(), names) {
		t.Errorf("a refused command left something behind: %q, before %q", w.names(), names)
	}
}

func TestWriteFileWithoutHardLinks(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	replace(t, &linkFile, func(string, string) error { return &os.LinkError{Err: errors.ErrUnsupported} })
	if err := writeFile(w.path("new"), []byte("data"), 0o600); err != nil || string(w.read("new")) != "data" {
		t.Errorf("fallback: %v", err)
	}
	if err := writeFile(w.path("new"), []byte("other"), 0o600); err == nil || string(w.read("new")) != "data" {
		t.Errorf("the fallback replaced a file: %v", err)
	}
	// The name is taken between the check and the write.
	replace(t, &linkFile, func(_, path string) error {
		return errors.Join(os.WriteFile(path, []byte("theirs"), 0o600), errors.ErrUnsupported)
	})
	if err := writeFile(w.path("raced"), []byte("ours"), 0o600); err == nil || string(w.read("raced")) != "theirs" {
		t.Errorf("the fallback replaced a file that appeared meanwhile: %v", err)
	}
	if names := w.names(); !slices.Equal(names, []string{"new", "raced"}) {
		t.Errorf("files left: %q", names)
	}
}

func TestIssueRecordedButNotWritten(t *testing.T) {
	w := newWorkspace(t)
	w.openGrant("second.json")
	w.sign("second.json", "second.sig")
	args := []string{"grant", "issue", "-db", w.path("log.sqlite"), "-grant", w.path("second.json"), "-signature", w.path("second.sig"),
		"-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("second-bundle.json")}
	full := linkFile
	replace(t, &linkFile, func(string, string) error { return os.ErrExist })
	leaf := w.leaves()
	out, errOut := w.run(2, args...)
	if out != "" || !strings.Contains(errOut, "grant recorded; rerun grant issue with the same inputs and an unused output path") {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
	linkFile = full
	if out, _ := w.run(0, args...); out != fmt.Sprintf("grant issued at leaf %d\n", leaf) {
		t.Errorf("rerun: stdout %q, want leaf %d", out, leaf)
	}
	if w.leaves() != leaf+1 {
		t.Errorf("%d leaves after the rerun, want %d", w.leaves(), leaf+1)
	}
}

func TestKeygenLeavesNoUnpairedPrivateKey(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	link := linkFile
	replace(t, &linkFile, func(from, to string) error {
		if to == w.path("a.pub") {
			return os.ErrExist
		}
		return link(from, to)
	})
	_, errOut := w.run(2, "keygen", "signer", "-private", w.path("a.key"), "-public", w.path("a.pub"))
	if len(w.names()) != 0 || !strings.Contains(errOut, "private key file was removed") {
		t.Errorf("files %q, stderr %q", w.names(), errOut)
	}
}

func TestKeygenWarnsOnWindows(t *testing.T) {
	for name, want := range map[string]bool{"linux": false, "windows": true} {
		t.Run(name, func(t *testing.T) {
			if name == "linux" && goos == "windows" {
				t.Skip("Windows does not provide the Unix file permissions this case requires")
			}
			replace(t, &goos, name)
			w := workspace{t: t, dir: t.TempDir()}
			_, errOut := w.run(0, "keygen", "log", "-private", w.path("log.key"), "-public", w.path("log.pub"))
			if strings.Contains(errOut, "no owner-only protection") != want {
				t.Errorf("stderr %q", errOut)
			}
		})
	}
}

func TestFingerprintMatchesTheKey(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	out, _ := w.run(0, "keygen", "tester", "-private", w.path("a.key"), "-public", w.path("a.pub"))
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(w.read("a.pub"))))
	if err != nil {
		t.Fatal(err)
	}
	digest := canon.Sum(raw)
	want := base64.StdEncoding.EncodeToString(digest[:])
	if out != "key generated\nfingerprint: "+want+"\n" {
		t.Errorf("keygen: %q", out)
	}
	if out, _ := w.run(0, "key", "fingerprint", "-public", w.path("a.pub")); out != want+"\nTXT record for _scopex.<domain>: scopex-key="+want+"\n" {
		t.Errorf("key fingerprint: %q", out)
	}
}

func TestRepeatedCheckpointKeepsItsEvidence(t *testing.T) {
	w := newWorkspace(t)
	args := []string{"log", "checkpoint", "-db", w.path("log.sqlite"), "-log-key", w.path("log.key"), "-origin", testOrigin}
	first, _ := w.run(0, args...)
	w.log(func(tx store.Writer) error {
		return tx.SaveCheckpoint([]byte(first), tlog.Extras{Cosignatures: [][]byte{[]byte("cosignature")}})
	})
	w.issue(0, "grant.json", "grant.sig", "again.json")
	if again, _ := w.run(0, args...); again != first || len(w.latest().Extras.Cosignatures) != 1 {
		t.Errorf("repeated: %q, first %q, evidence %v", again, first, w.latest().Extras)
	}
	fresh, _ := w.run(0, append(args, "-refresh")...)
	if cp := w.latest(); fresh == first || string(cp.Signed) != fresh || cp.Head.Size != 3 {
		t.Errorf("-refresh: %q, first %q, size %d", fresh, first, cp.Head.Size)
	}
}

func TestWritingNeedsTheLease(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	leaves := w.leaves()
	commands := [][]string{
		{"org", "add", "-db", db, "-org", "other", "-domains", "other.test", "-evidence", w.path("evidence")},
		{"key", "add", "-db", db, "-org", "demo", "-key-id", "key-2", "-public", w.path("tester.pub")},
		{"grant", "revoke", "-db", db, "-grant-id", "", "-key", w.path("signer.key"), "-key-id", "key-1"},
		{"log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin},
		{"grant", "issue", "-db", db, "-grant", w.path("grant.json"), "-signature", w.path("grant.sig"),
			"-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("again.json")},
		{"key", "revoke", "-db", db, "-org", "demo", "-key-id", "key-1"},
	}
	g, err := loadGrant(w.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	commands[2][5] = g.GrantID
	release, err := store.Lease(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range commands {
		if _, errOut := w.run(2, command...); !strings.Contains(errOut, store.ErrLeased.Error()) {
			t.Errorf("%s %s: stderr %q", command[0], command[1], errOut)
		}
	}
	if w.leaves() != leaves {
		t.Error("a refused command wrote to the log")
	}
	w.run(0, "log", "prove", "-db", db, "-from", "2")
	if err := release(); err != nil {
		t.Fatal(err)
	}
	for _, command := range commands {
		w.run(0, command...)
	}
}

func TestOlderCopyOfTheDatabaseIsRefused(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	older := w.read("log.sqlite")
	w.openGrant("second.json")
	w.sign("second.json", "second.sig")
	w.issue(0, "second.json", "second.sig", "second-bundle.json")
	if err := os.WriteFile(db, older, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"key", "add", "-db", db, "-org", "demo", "-key-id", "key-2", "-public", w.path("tester.pub")},
		{"log", "checkpoint", "-refresh", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin},
	} {
		if _, errOut := w.run(2, args...); !strings.Contains(errOut, logsign.ErrRolledBack.Error()) {
			t.Errorf("%s %s: stderr %q", args[0], args[1], errOut)
		}
	}
	// The record of a log whose database is gone stops a second log in its place.
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	w.run(2, "org", "add", "-create", "-db", db, "-org", "demo", "-domains", "example.test", "-evidence", w.path("evidence"))
	if !available(db) {
		t.Error("a new log was started beside the record of another")
	}
}

func TestOrgAddRefusesWhatItCannotRecord(t *testing.T) {
	w := newWorkspace(t)
	leaves := w.leaves()
	add := func(want int, org, domain, method string) string {
		_, errOut := w.run(want, "org", "add", "-db", w.path("log.sqlite"), "-org", org, "-domains", domain, "-method", method, "-evidence", w.path("evidence"))
		return errOut
	}
	if errOut := add(2, "sealed", "sealed.test", "eseal"); !strings.Contains(errOut, "cannot check a seal") {
		t.Errorf("eseal: stderr %q", errOut)
	}
	if errOut := add(2, "other", "example.test", "oidc-tenant"); !strings.Contains(errOut, "already in the log") {
		t.Errorf("domain of another organisation: stderr %q", errOut)
	}
	if w.leaves() != leaves {
		t.Error("a refused organisation is in the log")
	}
	if errOut := add(0, "named", "named.test", "dns"); !strings.Contains(errOut, "looks up no DNS record") {
		t.Errorf("dns: stderr %q", errOut)
	}
}

func TestIssueChecksUserVerification(t *testing.T) {
	w := newWorkspace(t)
	const rp, origin = "example.test", "https://example.test"
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// An EdDSA COSE key: kty OKP, alg EdDSA, crv Ed25519 and x.
	cose := append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, public...)
	w.run(0, "key", "add", "-db", w.path("log.sqlite"), "-org", "demo", "-key-id", "passkey", "-alg", "webauthn",
		"-public", w.write("passkey.cose", string(cose)), "-assurance", "idp-admin")
	w.openGrant("touched.json")
	g, err := loadGrant(w.path("touched.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	challenge := sig.PurposeGrant.Challenge(digest)
	client := fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q}`, base64.RawURLEncoding.EncodeToString(challenge[:]), origin)
	rpHash, clientHash := canon.Sum([]byte(rp)), canon.Sum([]byte(client))
	const userPresentOnly = 0x01
	authenticator := append(rpHash[:], userPresentOnly, 0, 0, 0, 1)
	envelope, err := canon.Marshal(sig.Envelope{KeyID: "passkey", Alg: sig.WebAuthn, AuthenticatorData: authenticator, ClientDataJSON: []byte(client),
		Signature: ed25519.Sign(private, append(bytes.Clone(authenticator), clientHash[:]...))})
	if err != nil {
		t.Fatal(err)
	}
	w.write("touched.sig", string(envelope))
	policy := []string{"-rp-id", rp, "-allowed-origin", origin}
	leaves := w.leaves()
	w.issue(2, "touched.json", "touched.sig", "touched-bundle.json", policy...)
	if w.leaves() != leaves {
		t.Error("a grant without user verification was recorded")
	}
	w.issue(0, "touched.json", "touched.sig", "touched-bundle.json", append(policy, "-require-user-verification=false")...)
}
