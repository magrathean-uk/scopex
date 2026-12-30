package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/tlog"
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

// witnessKey makes a C2SP verifier key for an Ed25519 witness.
func witnessKey(t *testing.T, name string, seed byte) string {
	t.Helper()
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	encoded := append([]byte{0x04}, public...) // The type of an Ed25519 cosignature key.
	id := sha256.Sum256(append([]byte(name+"\n"), encoded...))
	return fmt.Sprintf("%s+%x+%s", name, id[:4], base64.StdEncoding.EncodeToString(encoded))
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
	if cfg.Policy.KeyIdentity == nil || cfg.Policy.RequireTester || cfg.Policy.RequireIndependentIdentity || len(cfg.AcceptAsserted) != 0 ||
		cfg.AcceptUncheckedRevocation || !cfg.Policy.WebAuthn.RequireUserVerification || cfg.Policy.Witnesses != nil ||
		cfg.Policy.MinimumSigners != 1 || cfg.Policy.MaxCheckpointAge != verify.DefaultMaxCheckpointAge ||
		cfg.Policy.LogVerifierKey != "made-up log key" || cfg.http.IsValid() || cfg.httpToken != "" {
		t.Fatalf("unexpected defaults: %+v", cfg.Policy)
	}

	if notices := strings.Join(cfg.notices(), "\n"); !strings.Contains(notices, "revocation cannot be checked and no target can be authorised") {
		t.Fatalf("no notice about the missing server: %s", notices)
	}

	server := append(trust, "--server-url", "https://scopex.example.test")
	if cfg, err = configure(server); err != nil || !cfg.Policy.RequireTester {
		t.Fatalf("--server-url did not turn on --require-tester: %v", err)
	}
	if notices := strings.Join(cfg.notices(), "\n"); strings.Contains(notices, "revo") || !strings.Contains(notices, "--tester-key is not set") {
		t.Fatalf("unexpected notices with a server: %s", notices)
	}
	cfg, err = configure(append(server, "--require-tester=false", "--dns-check=false", "--accept-asserted", "example-org",
		"--accept-asserted=other-org=192.0.2.0/24", "--require-user-verification=false",
		"--require-independent-identity", "--minimum-signers", "2", "--max-checkpoint-age", "1h",
		"--http", "127.0.0.1:0", "--http-token-file", tokenPath))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.RequireTester || cfg.Policy.KeyIdentity != nil || len(cfg.AcceptAsserted) != 2 ||
		cfg.AcceptAsserted[0].OrgID != "example-org" || cfg.AcceptAsserted[0].Selector != nil ||
		cfg.AcceptAsserted[1].OrgID != "other-org" || cfg.AcceptAsserted[1].Selector == nil || cfg.Policy.WebAuthn.RequireUserVerification || !cfg.Policy.RequireIndependentIdentity ||
		cfg.Policy.MinimumSigners != 2 || cfg.Policy.MaxCheckpointAge != time.Hour || !cfg.http.IsValid() || cfg.httpToken != token {
		t.Fatalf("flags did not override the defaults: %+v", cfg.Policy)
	}

	first, second := witnessKey(t, "witness-1.example.test", 1), witnessKey(t, "witness-2.example.test", 2)
	cfg, err = configure(append(trust, "--accept-unchecked-revocation", "--witness-key", first, "--witness-key", second, "--witness-quorum", "1"))
	if err != nil {
		t.Fatal(err)
	}
	policy, ok := cfg.Policy.Witnesses.(cosign.Policy)
	if !ok || !slices.Equal(policy.Keys, []string{first, second}) || policy.Require != 1 || !cfg.AcceptUncheckedRevocation ||
		!strings.Contains(strings.Join(cfg.notices(), "\n"), "a grant that was revoked can still be authorised") {
		t.Fatalf("unexpected witness or revocation settings: %+v, %v", cfg.Policy.Witnesses, cfg.notices())
	}
}

func TestConfigureRefusals(t *testing.T) {
	dir := t.TempDir()
	trust := writeFile(t, dir, "log.pub", "made-up log key\n", 0o644)
	tokenPath := writeFile(t, dir, "http.token", strings.Repeat("t", 43), 0o600)
	short := writeFile(t, dir, "short.token", "made-up", 0o600)
	open := writeFile(t, dir, "open.key", "made-up key", 0o644)
	witness := witnessKey(t, "witness-1.example.test", 1)
	link := filepath.Join(dir, "link.pub")
	linkErr := os.Symlink(trust, link)

	for name, tc := range map[string]struct {
		args []string
		want string
		skip bool
	}{
		"no log key":             {args: []string{"--log-public-key", ""}, want: "--log-public-key: not set"},
		"missing log key":        {args: []string{"--log-public-key", filepath.Join(dir, "none")}, want: "--log-public-key: the file does not exist"},
		"linked log key":         {args: []string{"--log-public-key", link}, want: "--log-public-key: the file is a symbolic link", skip: linkErr != nil},
		"open tester key":        {args: []string{"--tester-key", open}, want: "--tester-key: the file permissions", skip: runtime.GOOS == "windows"},
		"every interface":        {args: []string{"--http", "0.0.0.0:0", "--http-token-file", tokenPath}, want: "--http: must be a loopback"},
		"HTTP without token":     {args: []string{"--http", "127.0.0.1:0"}, want: "--http-token-file, required with --http: not set"},
		"short HTTP token":       {args: []string{"--http", "127.0.0.1:0", "--http-token-file", short}, want: "--http-token-file: must hold at least 32"},
		"signer count":           {args: []string{"--minimum-signers", "0"}, want: "--minimum-signers: must be from 1 to"},
		"checkpoint age":         {args: []string{"--max-checkpoint-age", "made-up"}, want: "--max-checkpoint-age: invalid value"},
		"unknown flag":           {args: []string{"--tester-kee", "made-up"}, want: "--tester-kee: unknown flag"},
		"asserted, bare":         {args: []string{"--accept-asserted"}, want: "--accept-asserted: name the organisation"},
		"asserted, old switch":   {args: []string{"--accept-asserted=true"}, want: "ORG_ID=SELECTOR, for example example-org=192.0.2.0/24"},
		"asserted, next flag":    {args: []string{"--accept-asserted", "--dns-check=false"}, want: "--accept-asserted: name the organisation"},
		"asserted, bad selector": {args: []string{"--accept-asserted", "made-up=192.0.2.0/99"}, want: "--accept-asserted: name the organisation"},
		"witness key":            {args: []string{"--witness-key", "made-up"}, want: "--witness-key: not a C2SP"},
		"same witness twice":     {args: []string{"--witness-key", witness, "--witness-key", witness}, want: "--witness-key: not a C2SP"},
		"quorum without keys":    {args: []string{"--witness-quorum", "1"}, want: "--witness-quorum: must be from 1"},
		"quorum too large":       {args: []string{"--witness-key", witness, "--witness-quorum", "2"}, want: "--witness-quorum: must be from 1"},
		"stray argument":         {args: []string{"--dns-check", "made-up"}, want: "unexpected argument"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.skip {
				t.Skip("this platform cannot make the file")
			}
			_, err := configure(append([]string{"--log-public-key", trust}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, value := range []string{dir, "0.0.0.0", "made-up", witness} {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("the error repeats a value: %v", err)
				}
			}
		})
	}
}

// Any process on this machine can reach the loopback address, so the program must
// put the token check in front of its tools. The check has its own test in mcpserver.
func TestHTTPAsksForTheToken(t *testing.T) {
	const origin = "log.example.test/scopex"
	dir, token := t.TempDir(), strings.Repeat("t", 43)
	_, public, err := tlog.GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--root", dir, "--dns-check=false", "--log-public-key", writeFile(t, dir, "log.pub", public, 0o644), "--origin", origin,
		"--http", "127.0.0.1:0", "--http-token-file", writeFile(t, dir, "http.token", token, 0o600)}

	// The program reports the port that it was given on standard error only.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	stderr := os.Stderr
	os.Stderr = writer
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() {
		err := run(ctx, args)
		writer.Close()
		ended <- err
	}()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Errorf("the program ended with %v", err)
		}
		os.Stderr = stderr
	}()
	address := ""
	for lines := bufio.NewScanner(reader); address == "" && lines.Scan(); {
		if rest, ok := strings.CutPrefix(lines.Text(), "scopex-mcp listening on "); ok {
			address = rest
		}
	}
	if address == "" {
		t.Fatal("the program does not listen")
	}

	for authorization, want := range map[string]int{
		"":                      http.StatusUnauthorized,
		"Bearer " + token + "t": http.StatusUnauthorized,
		"Bearer " + token:       http.StatusOK,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+address+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("authorization %q: HTTP %d, want %d", authorization, res.StatusCode, want)
		}
	}
}
