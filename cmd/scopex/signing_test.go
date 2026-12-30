package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const testServer = "https://scopex.example.test"

func (w workspace) digest(name string) canon.Digest {
	w.t.Helper()
	g, err := loadGrant(w.path(name))
	if err != nil {
		w.t.Fatal(err)
	}
	digest, err := g.Digest()
	if err != nil {
		w.t.Fatal(err)
	}
	return digest
}

func (w workspace) publicKey(name string) ed25519.PublicKey {
	w.t.Helper()
	key, err := publicEd(w.path(name))
	if err != nil {
		w.t.Fatal(err)
	}
	return key
}

func (w workspace) json(name string, value any) string {
	w.t.Helper()
	data, err := canon.Marshal(value)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.write(name, string(data))
}

func (w workspace) decode(name string, dst any) {
	w.t.Helper()
	if err := canon.Decode(w.read(name), dst); err != nil {
		w.t.Fatal(err)
	}
}

func TestSignerSeesTheGrant(t *testing.T) {
	w := newWorkspace(t)
	digest := w.digest("grant.json")
	tester := canon.Sum(w.publicKey("tester.pub"))
	facts := []string{hex.EncodeToString(digest[:]), base64.StdEncoding.EncodeToString(digest[:]), testOrigin, "demo", "*.example.test",
		"recon", base64.StdEncoding.EncodeToString(tester[:]), `"Example Tester"`, `"soc@example.test"`, "Nobody checked it"}
	sign := []string{"grant", "sign", "-grant", w.path("grant.json"), "-key", w.path("signer.key"), "-key-id", "key-1", "-out", w.path("shown.sig"), "-expect-digest"}
	shownText, _ := w.run(0, "grant", "show", "-grant", w.path("grant.json"))
	_, signedText := w.run(0, append(sign, hex.EncodeToString(digest[:]))...)
	for _, fact := range facts {
		if !strings.Contains(shownText, fact) || !strings.Contains(signedText, fact) {
			t.Errorf("%q is missing from:\n%s\n---\n%s", fact, shownText, signedText)
		}
	}
	other := canon.Sum([]byte("another grant"))
	sign[slices.Index(sign, w.path("shown.sig"))] = w.path("refused.sig")
	for _, expect := range []string{base64.StdEncoding.EncodeToString(other[:]), "nonsense", ""} {
		w.run(2, append(sign, expect)...)
	}
	if !available(w.path("refused.sig")) {
		t.Error("a grant with another digest was signed")
	}
}

func TestInvisibleTextIsShownAndNotSigned(t *testing.T) {
	w := newWorkspace(t)
	const hidden = "plain\u202etxt.exe\u200b"
	wire := strings.Replace(string(w.read("grant.json")), `"notes":""`, `"notes":"`+hidden+`\nnext"`, 1)
	w.write("hidden.json", wire)
	out, errOut := w.run(0, "grant", "show", "-grant", w.path("hidden.json"))
	if !strings.Contains(out, `"plain[U+202E]txt.exe[U+200B][U+000A]next"`) || strings.ContainsAny(out+errOut, "\u202e\u200b") {
		t.Errorf("shown: %q, stderr %q", out, errOut)
	}
	w.run(2, "grant", "sign", "-grant", w.path("hidden.json"), "-key", w.path("signer.key"), "-key-id", "key-1", "-out", w.path("hidden.sig"))
	if !available(w.path("hidden.sig")) {
		t.Error("a grant with invisible text was signed")
	}
}

// The log has no checkpoint yet, so the store takes a grant for any origin and
// only the command's own check can refuse this one.
func TestIssueRefusesAGrantForAnotherLog(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	db := w.path("log.sqlite")
	w.keygen("signer", "signer")
	w.keygen("tester", "tester")
	w.keygen("log", "log", "-origin", testOrigin)
	w.run(0, "org", "add", "-create", "-db", db, "-org", "demo", "-domains", "example.test", "-evidence", w.write("evidence", testEvidence))
	w.run(0, "key", "add", "-db", db, "-org", "demo", "-key-id", "key-1", "-public", w.path("signer.pub"), "-assurance", "idp-admin")
	leaves := w.leaves()
	w.openGrant("elsewhere.json", "-origin", "other.example.test")
	w.sign("elsewhere.json", "elsewhere.sig")
	if errOut := w.issue(2, "elsewhere.json", "elsewhere.sig", "elsewhere-bundle.json"); !strings.Contains(errOut, "made for another log than this log key") {
		t.Errorf("stderr %q", errOut)
	}
	if w.leaves() != leaves {
		t.Error("the grant was recorded")
	}
}

func TestGrantNewNamesTheWrongFlag(t *testing.T) {
	w := newWorkspace(t)
	const secret = "SECRETVALUE"
	now := time.Now().UTC()
	good := map[string]string{"org": "demo", "domains": "example.test", "tester-name": "Example Tester", "tester-key": w.path("tester.pub"),
		"target": testTarget, "activities": "recon", "contact": "soc@example.test", "not-before": now.Format(time.RFC3339),
		"not-after": now.Add(time.Hour).Format(time.RFC3339), "out": w.path("new.json")}
	attempt := func(flag, value string) string {
		args := []string{"grant", "new"}
		for name, usual := range good {
			if name != flag {
				args = append(args, "-"+name, usual)
			}
		}
		if value != "" {
			args = append(args, "-"+flag, value)
		}
		_, errOut := w.run(2, args...)
		if strings.Contains(errOut, secret) {
			t.Errorf("-%s: the message repeats the value: %q", flag, errOut)
		}
		return errOut
	}
	for flag := range good {
		if errOut := attempt(flag, ""); !strings.Contains(errOut, "flag -"+flag+" is required") {
			t.Errorf("without -%s: stderr %q", flag, errOut)
		}
	}
	for flag, want := range map[string]string{"activities": "accepted are recon, ", "constraints": "accepted are no-dos, "} {
		if errOut := attempt(flag, secret); !strings.Contains(errOut, "flag -"+flag) || !strings.Contains(errOut, want) {
			t.Errorf("-%s: stderr %q", flag, errOut)
		}
	}
	if errOut := attempt("target", secret+"/x"); !strings.Contains(errOut, "-target number 1") {
		t.Errorf("-target: stderr %q", errOut)
	}
}

func TestRevocationSignedAwayFromTheLog(t *testing.T) {
	w := newWorkspace(t)
	g, err := loadGrant(w.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	signFor := func(grant, out string) {
		_, errOut := w.run(0, "grant", "sign-revocation", "-grant", w.path(grant), "-key", w.path("signer.key"), "-key-id", "key-1", "-out", w.path(out))
		if digest := w.digest(grant); !strings.Contains(errOut, hex.EncodeToString(digest[:])) {
			t.Errorf("the signer is not told the grant: %q", errOut)
		}
	}
	w.openGrant("other.json")
	signFor("other.json", "other.revocation")
	signFor("grant.json", "revocation")
	revoke := []string{"grant", "revoke", "-db", w.path("log.sqlite"), "-grant-id", g.GrantID, "-signature"}
	leaves := w.leaves()
	w.run(2, append(revoke, w.path("other.revocation"))...)
	w.run(2, append(revoke, w.path("grant.sig"))...)
	w.run(2, append(revoke, w.path("revocation"), "-at", time.Now().UTC().Format(time.RFC3339))...)
	if w.leaves() != leaves {
		t.Fatal("a refused revocation is in the log")
	}
	w.run(0, append(revoke, w.path("revocation"))...)
	if out, _ := w.run(1, "bundle", "verify", "-bundle", w.path("bundle.json"), "-target", testTarget, "-log-public-key", w.path("log.pub"),
		"-db", w.path("log.sqlite")); out != "revoked\n" {
		t.Errorf("verdict after the revocation: %q", out)
	}
}

// The server chooses the challenge. Whatever it sends, the only thing that may
// come out is a revocation of the grant that the signer named.
func TestRevocationChallengeIsRecomputed(t *testing.T) {
	w := newWorkspace(t)
	now := time.Now().UTC()
	digest := w.digest("grant.json")
	revocation := func(org string, grant canon.Digest, at time.Time) canon.Digest {
		d, err := tlog.RevocationDigest(org, grant, at)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	args := []string{"grant", "sign-revocation", "-grant", w.path("grant.json"), "-key", w.path("signer.key"), "-key-id", "key-1"}
	for name, tc := range map[string]struct {
		challenge any
		at        any
		code      int
	}{
		"this grant":        {revocation("demo", digest, now), now, 0},
		"a grant's digest":  {canon.Sum([]byte("a grant that the operator wrote")), now, 2},
		"this grant's own":  {digest, now, 2},
		"another grant":     {revocation("demo", canon.Sum([]byte("other")), now), now, 2},
		"another org":       {revocation("other", digest, now), now, 2},
		"another time":      {revocation("demo", digest, now), now.Add(time.Second), 2},
		"backdated":         {revocation("demo", digest, now.Add(-time.Hour)), now.Add(-time.Hour), 2},
		"far in the future": {revocation("demo", digest, now.Add(time.Hour)), now.Add(time.Hour), 2},
		"no challenge":      {nil, now, 2},
	} {
		t.Run(name, func(t *testing.T) {
			options := w.json("options", map[string]any{"ceremony_id": "ceremony", "challenge": tc.challenge, "revoked_at": tc.at,
				"alg": "ed25519", "timeout_ms": 300000, "added_later": true})
			out := strings.ReplaceAll(name, " ", "-") + ".body"
			w.run(tc.code, append(args, "-options", options, "-out", w.path(out))...)
			if tc.code != 0 {
				if !available(w.path(out)) {
					t.Fatal("a refused challenge was signed")
				}
				return
			}
			var body struct {
				Ceremony  string       `json:"ceremony_id"`
				Signature sig.Envelope `json:"signature"`
			}
			w.decode(out, &body)
			public, intent := w.publicKey("signer.pub"), revocation("demo", digest, now)
			if body.Ceremony != "ceremony" || sig.Verify(body.Signature, public, sig.PurposeRevocation, intent, sig.WebAuthnPolicy{}) != nil {
				t.Errorf("request body %+v", body)
			}
			if sig.Verify(body.Signature, public, sig.PurposeLegacy, intent, sig.WebAuthnPolicy{}) == nil {
				t.Error("the bare digest was signed")
			}
		})
	}
}

func TestProofsForAServer(t *testing.T) {
	w := newWorkspace(t)
	nonce := verify.TesterNonce(canon.Sum([]byte("a nonce")))
	served := w.json("nonce", map[string]any{"nonce": nonce[:], "expires_at": time.Now().UTC(), "origin": "https://evil.example.test"})
	options := w.json("options", map[string]any{"ceremony_id": "ceremony", "challenge": nonce[:]})
	tester, signer := w.publicKey("tester.pub"), w.publicKey("signer.pub")
	prove := []string{"tester", "prove", "-nonce", served, "-grant", w.path("grant.json"), "-target", testTarget}
	signUp := []string{"tester", "signup-request", "-nonce", served, "-key", w.path("tester.key"), "-name", "Example Tester"}
	enrol := []string{"key", "prove", "-options", options, "-key", w.path("signer.key"), "-org", "demo"}

	w.run(0, append(prove, "-key", w.path("tester.key"), "-audience", testServer, "-out", w.path("proof"))...)
	var proof struct {
		Nonce     verify.TesterNonce `json:"nonce"`
		Signature []byte             `json:"signature"`
	}
	w.decode("proof", &proof)
	if proof.Nonce != nonce || !verify.VerifyTesterProof(tester, verify.TesterProof{ExpectedNonce: nonce, Audience: testServer,
		Signature: proof.Signature}, w.digest("grant.json"), testTarget) {
		t.Error("the tester proof does not verify")
	}
	w.run(2, append(prove, "-key", w.path("signer.key"), "-audience", testServer, "-out", w.path("wrong"))...)

	w.run(0, append(signUp, "-origin", testServer, "-out", w.path("account"))...)
	var account struct {
		Name      string `json:"name"`
		PublicKey []byte `json:"public_key"`
		Nonce     []byte `json:"nonce"`
		Signature []byte `json:"signature"`
	}
	w.decode("account", &account)
	if account.Name != "Example Tester" || !bytes.Equal(account.PublicKey, tester) || !bytes.Equal(account.Nonce, nonce[:]) ||
		!sig.VerifyEd25519(tester, sig.SignUpMessage(testServer, nonce[:], tester), account.Signature) {
		t.Errorf("sign-up body %+v", account)
	}

	w.run(0, append(enrol, "-origin", testServer, "-out", w.path("enrolment"))...)
	var enrolment struct {
		Ceremony  string `json:"ceremony_id"`
		PublicKey []byte `json:"public_key"`
		Signature []byte `json:"signature"`
	}
	w.decode("enrolment", &enrolment)
	if enrolment.Ceremony != "ceremony" || !bytes.Equal(enrolment.PublicKey, signer) ||
		!sig.VerifyEd25519(signer, sig.EnrolmentMessage(testServer, "demo", nonce[:], signer), enrolment.Signature) {
		t.Errorf("enrolment body %+v", enrolment)
	}

	for _, origin := range []string{"scopex.example.test", testServer + "/", testServer + "/v1", "https://SCOPEX.example.test",
		"http://scopex.example.test", "https://user@scopex.example.test", testServer + "?a", ""} {
		w.run(2, append(prove, "-key", w.path("tester.key"), "-audience", origin, "-out", w.path("wrong"))...)
		w.run(2, append(signUp, "-origin", origin, "-out", w.path("wrong"))...)
		w.run(2, append(enrol, "-origin", origin, "-out", w.path("wrong"))...)
	}
	w.run(0, append(signUp, "-origin", "http://localhost:8080", "-out", w.path("loopback"))...)
}

func TestLogProveOutputPaths(t *testing.T) {
	w := newWorkspace(t)
	prove := []string{"log", "prove", "-db", w.path("log.sqlite"), "-index", "1"}
	folder, other := w.path("outputs"), w.path("other")
	for _, dir := range []string{folder, other} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	empty := func() {
		t.Helper()
		if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
			t.Errorf("files after a refused command: %v %v", entries, err)
		}
	}
	proof := filepath.Join(folder, "proof")
	spellings := []string{proof, folder + "/./proof", folder + "/../outputs/proof"}
	if err := os.Symlink(folder, w.path("link")); err == nil {
		spellings = append(spellings, filepath.Join(w.path("link"), "proof"))
	}
	// Whether these are two files depends on the file system.
	if err := os.WriteFile(filepath.Join(other, "case"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !available(filepath.Join(other, "CASE")) {
		spellings = append(spellings, filepath.Join(folder, "PROOF"))
	}
	for _, spelling := range spellings {
		if _, errOut := w.run(2, append(prove, "-out", proof, "-entry-out", spelling)...); !strings.Contains(errOut, "flag -entry-out must differ from -out") {
			t.Errorf("%s: stderr %q", spelling, errOut)
		}
		empty()
	}

	// The system follows the link before "..", so these paths lead to the folder
	// that holds the target of the link, not the link.
	nested := filepath.Join(folder, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(nested, filepath.Join(other, "link")); err == nil && goos != "windows" {
		through := filepath.Join(other, "link") + "/../proof"
		if _, errOut := w.run(2, append(prove, "-out", through, "-entry-out", proof)...); !strings.Contains(errOut, "flag -entry-out must differ from -out") {
			t.Errorf("%s: stderr %q", through, errOut)
		}
		if !available(proof) {
			t.Error("a refused command wrote the proof")
		}
		w.run(0, append(prove, "-out", through, "-entry-out", filepath.Join(other, "proof"))...)
		for _, path := range []string{proof, filepath.Join(other, "proof")} {
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		}
	}
	if err := os.Remove(nested); err != nil {
		t.Fatal(err)
	}
	empty()

	// A file that is there already stays as it is, and the other one is not written.
	kept := w.write("kept", "kept")
	for _, args := range [][]string{{"-out", kept, "-entry-out", proof}, {"-out", proof, "-entry-out", kept}, {"-out", kept, "-entry-out", kept}} {
		w.run(2, append(prove, args...)...)
		empty()
		if string(w.read("kept")) != "kept" {
			t.Errorf("%v: the existing file changed", args)
		}
	}

	// Two names in one folder, and one name in two folders.
	entry := filepath.Join(folder, "entry")
	stdout, _ := w.run(0, append(prove, "-out", proof, "-entry-out", entry)...)
	w.run(0, append(prove, "-out", filepath.Join(other, "proof"), "-entry-out", w.path("proof"))...)
	for path, want := range map[string]string{proof: stdout, filepath.Join(other, "proof"): stdout} {
		if data, err := os.ReadFile(path); err != nil || string(data)+"\n" != want {
			t.Errorf("%s: %q %v, want %q", path, data, err, want)
		}
	}
	if data, err := os.ReadFile(entry); err != nil || len(data) == 0 || !bytes.Equal(data, w.read("proof")) {
		t.Errorf("entry %q %v, want %q", data, err, w.read("proof"))
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 2 {
		t.Errorf("files beside the proof and the entry: %v %v", entries, err)
	}
}

func TestLogProofs(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	w.run(0, "key", "add", "-db", db, "-org", "demo", "-key-id", "key-2", "-public", w.path("tester.pub"))
	checkpoint := []string{"log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin, "-out"}

	// The leaf count is 4 here, but only size 3 is signed.
	w.write("signed.note", string(w.latest().Signed))
	_, errOut := w.run(0, "log", "prove", "-db", db, "-from", "2", "-out", w.path("proof"))
	if !strings.Contains(errOut, "size 3") || !strings.Contains(errOut, "covers yet: 1;") {
		t.Errorf("log prove: stderr %q", errOut)
	}
	w.run(0, "log", "prove", "-db", db, "-index", "2", "-out", w.path("inclusion"), "-entry-out", w.path("entry"))
	w.run(0, "log", "prove", "-db", db, "-index", "1", "-out", w.path("inclusion-1"), "-entry-out", w.path("entry-1"))
	if _, errOut := w.run(2, "log", "prove", "-db", db, "-index", "3"); !strings.Contains(errOut, "size 3 has no entry") {
		t.Errorf("entry without a checkpoint: stderr %q", errOut)
	}
	w.run(0, append(checkpoint, w.path("newest.note"))...)
	w.write("bad.note", strings.Replace(string(w.latest().Signed), "\n4\n", "\n5\n", 1))
	w.write("garbage", "{}x")
	// A second history of two entries, signed with the same key.
	fork := w.path("fork.sqlite")
	w.run(0, "org", "add", "-create", "-db", fork, "-org", "demo", "-domains", "example.test", "-evidence", w.path("evidence"))
	w.run(0, "key", "add", "-db", fork, "-org", "demo", "-key-id", "key-1", "-public", w.path("tester.pub"))
	w.run(0, "log", "checkpoint", "-db", fork, "-log-key", w.path("log.key"), "-origin", testOrigin, "-out", w.path("fork.note"))

	trust := []string{"-log-public-key", w.path("log.pub")}
	for _, tc := range []struct {
		name            string
		old, new, proof string
		code            int
		stderr          string
	}{
		{"extends", "old.note", "signed.note", "proof", 0, ""},
		{"swapped", "signed.note", "old.note", "proof", 2, "swap them"},
		{"other sizes", "old.note", "newest.note", "proof", 2, "covers sizes 2 to 3"},
		{"inclusion proof", "old.note", "signed.note", "inclusion", 2, "log verify-inclusion"},
		{"unreadable", "old.note", "signed.note", "garbage", 2, "does not hold a consistency proof"},
		{"fork", "old.note", "fork.note", "proof", 1, "two histories"},
		{"forged checkpoint", "old.note", "bad.note", "proof", 1, "newer checkpoint is not signed"},
	} {
		args := append([]string{"log", "verify-consistency", "-old", w.path(tc.old), "-new", w.path(tc.new), "-proof", w.path(tc.proof)}, trust...)
		out, errOut := w.run(tc.code, args...)
		if want := []string{"valid\n", "invalid\n", ""}[tc.code]; out != want || !strings.Contains(errOut, tc.stderr) {
			t.Errorf("%s: stdout %q, stderr %q", tc.name, out, errOut)
		}
	}
	for _, tc := range []struct {
		name                     string
		checkpoint, entry, proof string
		code                     int
		stderr                   string
	}{
		{"included", "signed.note", "entry", "inclusion", 0, ""},
		{"another entry", "signed.note", "entry-1", "inclusion", 1, "does not show this entry"},
		{"another place", "signed.note", "entry", "inclusion-1", 1, "does not show this entry"},
		{"not covered", "old.note", "entry", "inclusion", 2, "covers only the first 2"},
		{"consistency proof", "signed.note", "entry", "proof", 2, "log verify-consistency"},
		{"no entry", "signed.note", "garbage", "inclusion", 2, "-entry"},
		{"forged checkpoint", "bad.note", "entry", "inclusion", 1, "checkpoint is not signed"},
	} {
		args := append([]string{"log", "verify-inclusion", "-checkpoint", w.path(tc.checkpoint), "-entry", w.path(tc.entry), "-proof", w.path(tc.proof)}, trust...)
		out, errOut := w.run(tc.code, args...)
		if want := []string{"valid\n", "invalid\n", ""}[tc.code]; out != want || !strings.Contains(errOut, tc.stderr) {
			t.Errorf("%s: stdout %q, stderr %q", tc.name, out, errOut)
		}
	}

	// The origin comes from the log key: another one is refused, and so is a
	// file that holds no log key.
	check := []string{"log", "verify-consistency", "-old", w.path("old.note"), "-new", w.path("signed.note"), "-proof", w.path("proof")}
	for _, args := range [][]string{
		{"-log-public-key", w.path("log.pub"), "-origin", localOrigin},
		{"-log-public-key", w.path("log.pub"), "-origin", ""},
		{"-log-public-key", w.path("tester.pub")},
	} {
		if out, errOut := w.run(2, append(check, args...)...); out != "" || errOut == "" {
			t.Errorf("%q: stdout %q, stderr %q", args, out, errOut)
		}
	}

	// The proof is JSON anyway, so --json changes nothing, and the file holds
	// the same bytes.
	for _, query := range [][]string{{"-index", "1"}, {"-from", "2"}} {
		args := append([]string{"log", "prove", "-db", db}, query...)
		file := "printed" + query[0]
		plain, notes := w.run(0, append(args, "-out", w.path(file))...)
		asJSON, sameNotes := w.run(0, append(args, "--json")...)
		if plain != asJSON || notes != sameNotes || plain != string(w.read(file))+"\n" || !strings.HasPrefix(plain, "{") {
			t.Errorf("%v: %q, with --json %q; stderr %q and %q", query, plain, asJSON, notes, sameNotes)
		}
	}
}
