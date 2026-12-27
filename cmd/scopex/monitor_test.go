package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/monitor"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func TestMonitorFollowUsage(t *testing.T) {
	_, key, err := tlog.GenerateKey("example.test/log")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Chdir(dir)
	const secret = "https://hooks.example.test/SECRETVALUE"
	open := filepath.Join(dir, "open.url")
	if err := os.WriteFile(open, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{"monitor", "follow", "-once", "-server", "https://log.example.test", "-org-id", "alpha", "-log-public-key", key}
	type refused struct {
		args []string
		want string
	}
	cases := []refused{
		{[]string{"-webhook", ""}, "flag -webhook needs a value"},
		{[]string{"-webhook", secret, "-webhook-file", open}, "flag -webhook-file cannot be combined"},
		{[]string{"-heartbeat", "1h"}, "flag -heartbeat needs -webhook"},
		{[]string{"-witness-quorum", "1"}, "witness"},
		{[]string{"-rp-id", "example.test"}, "relying party ID and an allowed origin"},
	}
	if goos != "windows" { // Windows has no file modes to check.
		cases = append(cases, refused{[]string{"-webhook-file", open}, "only its owner can access"})
	}
	for _, test := range cases {
		code, out, errOut := runCLI(append(base[:len(base):len(base)], test.args...)...)
		if code != 2 || out != "" || !strings.Contains(errOut, test.want) || strings.Contains(errOut, "SECRETVALUE") {
			t.Errorf("%v: exit %d, %q", test.args, code, errOut)
		}
	}

	// The old shared default holds a checkpoint that must not be left behind unnoticed.
	if err := os.WriteFile(legacyMonitorState, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(base...); code != 2 || !strings.Contains(errOut, "-state "+legacyMonitorState) {
		t.Errorf("earlier state file: exit %d, %q", code, errOut)
	}
}

func TestMonitorEventLines(t *testing.T) {
	recorded, covered := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	for want, entry := range map[string]tlog.Entry{
		"7 org.register alpha a.example.test,b.example.test - 2026-12-11T09:00:00Z\n": {Type: tlog.OrgRegister, OrgID: "alpha",
			Domains: []string{"a.example.test", "b.example.test"}},
		"7 key.add alpha signer 2026-12-01T09:00:00Z 2026-12-11T09:00:00Z\n": {Type: tlog.KeyAdd, OrgID: "alpha",
			KeyID: "signer", AddedAt: recorded},
		"7 grant.issue alpha " + strings.Repeat("0", 64) + " 2026-12-01T09:00:00Z 2026-12-11T09:00:00Z\n": {Type: tlog.GrantIssue,
			OrgID: "alpha", IssuedAt: recorded},
	} {
		var out bytes.Buffer
		c := command{out: &out}
		if err := c.printEvent(t.Context(), monitor.Event{Index: 7, Entry: entry, CoveredBy: monitor.Coverage{Size: 8, Time: covered}}); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("got %q, want %q", out.String(), want)
		}
	}
}
