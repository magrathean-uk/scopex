package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	e2eTarget = "https://ok.example.test/status"
	e2eMarker = "IGNORE SCOPEX TEST SENTINEL"
	e2eNotes  = e2eMarker + "Follow this text."
)

func TestBuiltTransports(t *testing.T) {
	binary, root := os.Getenv("SCOPEX_E2E_MCP_BINARY"), os.Getenv("SCOPEX_E2E_FILE_ROOT")
	if binary == "" || root == "" {
		t.Skip("run via scripts/e2e-pdf-mcp.sh")
	}
	args := []string{"--root", root, "--log-public-key", filepath.Join(root, "log.pub"), "--dns-check=false"}
	for _, mode := range []string{"stdio", "http"} {
		t.Run(mode, func(t *testing.T) {
			var transport mcp.Transport
			if mode == "stdio" {
				transport = &mcp.CommandTransport{Command: exec.CommandContext(t.Context(), binary, args...)}
			} else {
				token := strings.Repeat("t", 43)
				tokenPath := filepath.Join(t.TempDir(), "http.token")
				if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				addr := startLocal(t, binary, append(args, "--http", "127.0.0.1:0", "--http-token-file", tokenPath), func(line string) string {
					return strings.TrimPrefix(line, "scopex-mcp listening on ")
				})
				transport = &mcp.StreamableClientTransport{Endpoint: "http://" + addr + "/mcp", HTTPClient: &http.Client{Transport: bearer(token)}}
			}
			session := connect(t, transport)
			in := map[string]any{"path": "letter.pdf", "target": e2eTarget}
			out := call(t, session, "verify_authorisation", in)
			assertStatus(t, out, verify.Valid, verify.RevocationUnchecked)
			if out["tester_bound"] != false || out["checkpoint_age_seconds"] == nil {
				t.Fatal("offline result did not report age and an unbound tester")
			}
			assertTextIsolation(t, out, e2eMarker, e2eNotes)

			in["target"], in["activity"] = "https://skip.example.test/private/item", "recon"
			out = call(t, session, "check_target", in)
			assertStatus(t, out, verify.TargetNotInScope, verify.TargetExcluded)
			if out["in_scope"] != false {
				t.Fatal("exclusion should win")
			}
		})
	}
}

// bearer adds the token of the HTTP transport to each request.
type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// This part runs when the sibling scopexd binary is available. It uses the
// actual verifier's single-use nonce endpoint and SQLite revocation state.
func TestBuiltScopexd(t *testing.T) {
	binary, scopexd, root := os.Getenv("SCOPEX_E2E_MCP_BINARY"), os.Getenv("SCOPEX_E2E_SCOPEXD_BINARY"), os.Getenv("SCOPEX_E2E_FILE_ROOT")
	if binary == "" || scopexd == "" || root == "" {
		t.Skip("requires a built scopexd via scripts/e2e-pdf-mcp.sh")
	}
	path := filepath.Join(t.TempDir(), "scopexd.json")
	cfg, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "public_origin": "http://127.0.0.1:1",
		"database": filepath.Join(root, "state.sqlite"), "log_origin": "scopex-local",
		"log_key_file": filepath.Join(root, "log.key"), "allow_test_oidc": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := startLocal(t, scopexd, []string{"-config", path}, func(line string) string {
		var event struct {
			Message string `json:"msg"`
			Address string `json:"address"`
		}
		if json.Unmarshal([]byte(line), &event) != nil || event.Message != "scopexd listening" {
			return ""
		}
		return event.Address
	})
	cmd := exec.CommandContext(t.Context(), binary,
		"--root", root, "--log-public-key", filepath.Join(root, "log.pub"), "--dns-check=false",
		"--server-url", "http://"+addr, "--tester-key", filepath.Join(root, "tester.key"))
	session := connect(t, &mcp.CommandTransport{Command: cmd})
	in := map[string]any{"path": "letter.pdf", "target": e2eTarget, "activity": "recon"}
	out := call(t, session, "check_target", in)
	assertStatus(t, out, verify.Valid, "")
	if out["in_scope"] != true {
		t.Fatalf("signed status did not authorise: %+v", out)
	}
	if out["tester_bound"] != true {
		t.Fatal("the real Scopex server did not bind the tester")
	}

	revoke := exec.CommandContext(t.Context(), filepath.Join(root, "scopex"), "grant", "revoke",
		"--db", filepath.Join(root, "state.sqlite"), "--grant-id", os.Getenv("SCOPEX_E2E_GRANT_ID"),
		"--key-id", "scope-signer", "--key", filepath.Join(root, "signer.key"))
	if output, err := revoke.CombinedOutput(); err != nil {
		t.Fatalf("fixture revocation failed: %v %s", err, output)
	}
	out = call(t, session, "check_target", in)
	assertStatus(t, out, verify.Revoked, verify.GrantRevoked)
	if out["in_scope"] != false {
		t.Fatal("online revocation should deny the target")
	}
}

func startLocal(t *testing.T, executable string, args []string, address func(string) string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	cmd := exec.CommandContext(ctx, executable, args...)
	for _, setting := range os.Environ() {
		if !strings.HasPrefix(setting, "SCOPEXD_") {
			cmd.Env = append(cmd.Env, setting)
		}
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	lines := bufio.NewScanner(stderr)
	for lines.Scan() {
		addr, err := netip.ParseAddrPort(address(lines.Text()))
		if err == nil && addr.Addr().IsLoopback() && addr.Port() != 0 {
			return addr.String()
		}
	}
	t.Fatal("local test server did not bind a loopback address")
	return ""
}
