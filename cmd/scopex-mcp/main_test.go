package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/verify"
)

func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// The umask can narrow the mode of a new file.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigure(t *testing.T) {
	dir := t.TempDir()
	trust := []string{"--log-public-key", writeFile(t, dir, "log.pub", "made-up log key\n", 0o644)}
	token := strings.Repeat("t", 43)
	tokenPath := writeFile(t, dir, "http.token", token+"\n", 0o600)

	cfg, err := configure(trust)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.KeyIdentity == nil || cfg.Policy.RequireTester || cfg.Policy.RequireIndependentIdentity || cfg.AcceptAsserted ||
		cfg.Policy.MinimumSigners != 1 || cfg.Policy.MaxCheckpointAge != verify.DefaultMaxCheckpointAge ||
		cfg.Policy.LogVerifierKey != "made-up log key" || cfg.http.IsValid() || cfg.httpToken != "" {
		t.Fatalf("unexpected defaults: %+v", cfg.Policy)
	}

	server := append(trust, "--server-url", "https://scopex.example.test")
	if cfg, err = configure(server); err != nil || !cfg.Policy.RequireTester {
		t.Fatalf("--server-url did not turn on --require-tester: %v", err)
	}
	cfg, err = configure(append(server, "--require-tester=false", "--dns-check=false", "--accept-asserted",
		"--require-independent-identity", "--minimum-signers", "2", "--max-checkpoint-age", "1h",
		"--http", "127.0.0.1:0", "--http-token-file", tokenPath))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.RequireTester || cfg.Policy.KeyIdentity != nil || !cfg.AcceptAsserted || !cfg.Policy.RequireIndependentIdentity ||
		cfg.Policy.MinimumSigners != 2 || cfg.Policy.MaxCheckpointAge != time.Hour || !cfg.http.IsValid() || cfg.httpToken != token {
		t.Fatalf("flags did not override the defaults: %+v", cfg.Policy)
	}
}

func TestConfigureRefusals(t *testing.T) {
	dir := t.TempDir()
	trust := writeFile(t, dir, "log.pub", "made-up log key\n", 0o644)
	tokenPath := writeFile(t, dir, "http.token", strings.Repeat("t", 43), 0o600)
	short := writeFile(t, dir, "short.token", "made-up", 0o600)
	open := writeFile(t, dir, "open.key", "made-up key", 0o644)
	link := filepath.Join(dir, "link.pub")
	linkErr := os.Symlink(trust, link)

	for name, tc := range map[string]struct {
		args []string
		want string
		skip bool
	}{
		"no log key":         {args: []string{"--log-public-key", ""}, want: "--log-public-key: not set"},
		"missing log key":    {args: []string{"--log-public-key", filepath.Join(dir, "none")}, want: "--log-public-key: the file does not exist"},
		"linked log key":     {args: []string{"--log-public-key", link}, want: "--log-public-key: the file is a symbolic link", skip: linkErr != nil},
		"open tester key":    {args: []string{"--tester-key", open}, want: "--tester-key: the file permissions", skip: runtime.GOOS == "windows"},
		"every interface":    {args: []string{"--http", "0.0.0.0:0", "--http-token-file", tokenPath}, want: "--http: must be a loopback"},
		"HTTP without token": {args: []string{"--http", "127.0.0.1:0"}, want: "--http-token-file, required with --http: not set"},
		"short HTTP token":   {args: []string{"--http", "127.0.0.1:0", "--http-token-file", short}, want: "--http-token-file: must hold at least 32"},
		"signer count":       {args: []string{"--minimum-signers", "0"}, want: "--minimum-signers: must be from 1 to"},
		"checkpoint age":     {args: []string{"--max-checkpoint-age", "made-up"}, want: "--max-checkpoint-age: invalid value"},
		"unknown flag":       {args: []string{"--tester-kee", "made-up"}, want: "--tester-kee: unknown flag"},
		"stray argument":     {args: []string{"--dns-check", "made-up"}, want: "unexpected argument"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.skip {
				t.Skip("this platform cannot make the file")
			}
			_, err := configure(append([]string{"--log-public-key", trust}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, value := range []string{dir, "0.0.0.0", "made-up"} {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("the error repeats a value: %v", err)
				}
			}
		})
	}
}
