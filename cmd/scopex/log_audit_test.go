package main

import (
	"database/sql"
	"os"
	"strings"
	"testing"
)

func TestLogAudit(t *testing.T) {
	w := newWorkspace(t)
	db := w.path("log.sqlite")
	w.keygen("log", "same-name", "-origin", testOrigin)
	audit := func(want int, stdout, stderr string, extra ...string) {
		t.Helper()
		out, errOut := w.run(want, append([]string{"log", "audit", "-db", db, "-log-key", w.path("log.key")}, extra...)...)
		if out != stdout || !strings.Contains(errOut, stderr) || (stderr == "" && errOut != "") {
			t.Errorf("stdout %q, stderr %q, want %q and %q", out, errOut, stdout, stderr)
		}
	}
	checkpoint := []string{"log", "checkpoint", "-db", db, "-log-key", w.path("log.key"), "-origin", testOrigin}
	old := w.read("log.sqlite")

	audit(0, "valid\n", "")
	audit(0, "valid\n", "", "-origin", testOrigin)
	audit(2, "", "origin", "-origin", "other.example.test")
	audit(1, "invalid\n", "does not belong to this log", "-log-key", w.path("same-name.key"))

	g, err := loadGrant(w.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	w.run(0, "grant", "revoke", "-db", db, "-grant-id", g.GrantID, "-key-id", "key-1", "-key", w.path("signer.key"))
	audit(1, "invalid\n", "scopex log checkpoint")
	w.run(0, checkpoint...)
	audit(0, "valid\n", "")

	// The leaf of the revocation is still there, but nothing that answers a
	// verifier would find it.
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("UPDATE grants SET revoke_idx = NULL"); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	audit(1, "invalid\n", "does not match its table row")
	if out, _ := w.run(1, "--json", "log", "audit", "-db", db, "-log-key", w.path("log.key")); !strings.Contains(out, `"status":"invalid"`) {
		t.Errorf("--json: stdout %q", out)
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(db, old, 0o600); err != nil {
		t.Fatal(err)
	}
	audit(1, "invalid\n", "restore the newest database")
}

func TestLogAuditNeedsACheckpoint(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	db := w.path("log.sqlite")
	w.keygen("log", "log")
	w.run(2, "log", "audit", "-db", db, "-log-key", w.path("log.key"))
	w.run(0, "org", "add", "-create", "-db", db, "-org", "demo", "-domains", "example.test", "-evidence", w.write("evidence", testEvidence))
	if out, errOut := w.run(2, "log", "audit", "-db", db, "-log-key", w.path("log.key")); out != "" || !strings.Contains(errOut, "scopex log checkpoint") {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
}
