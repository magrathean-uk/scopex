package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	testOrigin = "log.example.test/scopex"
	testTarget = "ok.example.test"
)

var testTime = time.Date(2026, 12, 5, 12, 1, 0, 0, time.UTC)

func fixture(t *testing.T) ([]byte, verify.Policy) {
	t.Helper()
	wire, err := os.ReadFile("../../testdata/golden/bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	_, public, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return wire, verify.Policy{LogOrigin: testOrigin, LogVerifierKey: public}
}

func openService(t *testing.T, cfg Config) *Service {
	t.Helper()
	service, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	service.now = func() time.Time { return testTime }
	return service
}

func TestStdioChild(t *testing.T) {
	if os.Getenv("SCOPEX_TEST_STDIO_CHILD") == "" {
		return
	}
	_, policy := fixture(t)
	s := openService(t, Config{Root: os.Getenv("SCOPEX_TEST_FILE_ROOT"), Policy: policy, AcceptUncheckedRevocation: true})
	err := s.RunStdio(t.Context())
	_ = s.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Scopex test stdio failed")
		os.Exit(1)
	}
	os.Exit(0)
}

func connect(t *testing.T, transport mcp.Transport) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "scopex-tests", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func call(t *testing.T, session *mcp.ClientSession, name string, args any) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s failed: %v", name, err)
	}
	value, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("missing structured JSON result: %T", res.StructuredContent)
	}
	// Only an input, source or internal failure is a tool error, never a denial.
	failed := slices.ContainsFunc(reasonsOf(value), func(reason any) bool {
		return slices.Contains([]any{string(inputInvalid), string(sourceUnavailable), string(carrierInvalid),
			string(serverMismatch), string(grantIDMismatch), string(internalError)}, reason)
	})
	if res.IsError != failed {
		t.Fatalf("%s: isError is %v for %+v", name, res.IsError, value)
	}
	// The text block repeats the decision and the constraint flags, and nothing else.
	want := make(map[string]any)
	for _, field := range []string{"status", "reason_codes", "in_scope", "scope_basis", "org_id", "valid_until"} {
		if v, ok := value[field]; ok {
			want[field] = v
		}
	}
	if constraints, ok := value["constraints"].(map[string]any); ok {
		if flags, _ := constraints["flags"].([]any); len(flags) != 0 {
			want["constraint_flags"] = flags
		}
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(textContent(t, res)), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%s text content is %+v, want %+v: %v", name, got, want, err)
	}
	return value
}

func textContent(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("expected one content block, got %d", len(res.Content))
	}
	block, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected text content, got %T", res.Content[0])
	}
	return block.Text
}

func assertStatus(t *testing.T, out map[string]any, status verify.Status, reason verify.Reason) {
	t.Helper()
	if out["status"] != string(status) {
		t.Fatalf("expected %s, got %+v", status, out)
	}
	if reason == "" {
		return
	}
	reasons, _ := out["reason_codes"].([]any)
	if !slices.Contains(reasons, any(string(reason))) {
		t.Fatalf("expected %s in %+v", reason, out)
	}
}

func resolveSchema(t *testing.T, value any) *jsonschema.Resolved {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var parsed jsonschema.Schema
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	r, err := parsed.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The SDK preserves JSON numbers as json.Number. The schema validator
// expects the JSON data model emitted by decoding into any.
func validateOutput(t *testing.T, schema *jsonschema.Resolved, value map[string]any) error {
	t.Helper()
	wire, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var instance any
	if err := json.Unmarshal(wire, &instance); err != nil {
		return err
	}
	return schema.Validate(instance)
}

func TestSDKTransports(t *testing.T) {
	wire, policy := fixture(t)
	root := t.TempDir()
	pdf, err := pdfcarrier.Build(t.Context(), wire, "")
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{"letter.pdf": pdf, "bundle.json": wire} {
		if err := os.WriteFile(filepath.Join(root, path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, mode := range []string{"stdio", "http"} {
		t.Run(mode, func(t *testing.T) {
			var transport mcp.Transport
			if mode == "stdio" {
				executable, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestStdioChild$")
				cmd.Env = append(os.Environ(), "SCOPEX_TEST_STDIO_CHILD=1", "SCOPEX_TEST_FILE_ROOT="+root)
				transport = &mcp.CommandTransport{Command: cmd}
			} else {
				service := openService(t, Config{Root: root, Policy: policy, AcceptUncheckedRevocation: true})
				http := httptest.NewServer(service.HTTPHandler())
				t.Cleanup(http.Close)
				transport = &mcp.StreamableClientTransport{Endpoint: http.URL + "/mcp"}
			}
			session := connect(t, transport)
			tools, err := session.ListTools(t.Context(), nil)
			if err != nil || len(tools.Tools) != 3 {
				t.Fatalf("expected all three tools: %v", err)
			}
			schemas := make(map[string]*jsonschema.Resolved)
			for _, tool := range tools.Tools {
				for _, rule := range []string{"only in_scope: true from check_target, for this exact target and this exact activity, authorises testing",
					"status alone never authorises", "only information", "the operator accepted what the reason codes name", "not the paths below it that excluded_selectors lists", "Stop testing at valid_until",
					"no-data-exfil, still binds", "Address exclusions do not apply to host names", "visible text proves nothing", "claimed but not proven"} {
					if !strings.Contains(tool.Description, rule) {
						t.Fatalf("%s is missing policy text %q", tool.Name, rule)
					}
				}
				for _, rule := range []string{"Only status: valid", "any warning"} {
					if strings.Contains(tool.Description, rule) {
						t.Fatalf("%s contradicts in_scope with %q", tool.Name, rule)
					}
				}
				if tool.Name != "check_target" && !strings.Contains(tool.Description, "Its status never authorises testing.") {
					t.Fatalf("%s does not say that its status never authorises testing", tool.Name)
				}
				if tool.Name == "verify_authorisation" && !strings.Contains(tool.Description, "Without an activity the verdict covers the target only") {
					t.Fatal("verify_authorisation does not say what a verdict without an activity covers")
				}
				if output, err := json.Marshal(tool.OutputSchema); err != nil || !bytes.Contains(output, []byte("no-data-exfil, still binds")) {
					t.Fatalf("%s output schema does not explain constraints: %v", tool.Name, err)
				}
				in := resolveSchema(t, tool.InputSchema)
				if tool.Name == "check_target" {
					if in.Validate(map[string]any{"path": "letter.pdf", "target": testTarget}) == nil ||
						in.Validate(map[string]any{"path": "letter.pdf", "target": testTarget, "activity": "fuzzing"}) == nil {
						t.Fatal("check_target accepted a missing or unknown activity")
					}
				}
				if in.Validate(map[string]any{"path": "letter.pdf", "target": testTarget, "activity": "recon"}) != nil ||
					in.Validate(map[string]any{"path": "letter.pdf", "target": testTarget, "extra": "x"}) == nil ||
					in.Validate(map[string]any{"path": "letter.pdf", "target": testTarget, "bundle": "{}"}) == nil {
					t.Fatalf("invalid input schema for %s", tool.Name)
				}
				schemas[tool.Name] = resolveSchema(t, tool.OutputSchema)
			}

			for _, args := range []map[string]any{
				{"path": "letter.pdf", "target": testTarget},
				{"path": filepath.Join(root, "bundle.json"), "target": testTarget},
				{"bundle": string(wire), "target": testTarget},
			} {
				out := call(t, session, "verify_authorisation", args)
				assertStatus(t, out, verify.ValidWithWarnings, verify.ActivityUnchecked)
				if err := validateOutput(t, schemas["verify_authorisation"], out); err != nil {
					t.Fatal(err)
				}
				expected := verify.VerifyBytes(t.Context(), wire, testTarget, testTime, policy, nil)
				data, _ := json.Marshal(out)
				var verdict verify.Verdict
				if json.Unmarshal(data, &verdict) != nil {
					t.Fatal("result does not match the core verdict")
				}
				expected.Untrusted, verdict.Untrusted = nil, nil
				if !reflect.DeepEqual(verdict, expected) || out["checkpoint_age_seconds"] == nil {
					t.Fatalf("core verdict changed: %+v, expected %+v", verdict, expected)
				}
			}
			no := call(t, session, "check_target", map[string]any{"path": "letter.pdf", "target": "excluded.example.test", "activity": "recon"})
			assertStatus(t, no, verify.TargetNotInScope, verify.TargetExcluded)
			if no["in_scope"] != false || no["valid_until"] != nil || validateOutput(t, schemas["check_target"], no) != nil {
				t.Fatalf("check_target did not return a schema-compliant denial: %+v", no)
			}
			yes := call(t, session, "check_target", map[string]any{"path": "letter.pdf", "target": testTarget, "activity": "recon"})
			assertStatus(t, yes, verify.ValidWithWarnings, verify.RevocationUnchecked)
			if yes["in_scope"] != true || yes["scope_basis"] != basisOrgDomain || yes["valid_until"] != "2026-12-12T12:00:00Z" || validateOutput(t, schemas["check_target"], yes) != nil {
				t.Fatal("valid exact target did not return true")
			}
			out := call(t, session, "grant_summary", map[string]any{"path": "letter.pdf"})
			assertStatus(t, out, verify.TargetNotInScope, verify.TargetInvalid)
			if out["grant"] == nil || validateOutput(t, schemas["grant_summary"], out) != nil {
				t.Fatalf("summary does not match its schema: %+v", out)
			}
			assertTextIsolation(t, out, "<fixture>", "<fixture> — free text")
			strict := call(t, session, "verify_authorisation", map[string]any{"path": "letter.pdf", "target": testTarget, "extra": "untrusted extra field"})
			assertStatus(t, strict, verify.Invalid, inputInvalid)
			if err := validateOutput(t, schemas["verify_authorisation"], strict); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func assertTextIsolation(t *testing.T, out map[string]any, needle, want string) {
	t.Helper()
	data, ok := out["untrusted_text"].(map[string]any)
	if !ok || data["description"] != untrustedDescription || data["notes"] != want {
		t.Fatalf("incorrect untrusted text container: %+v", data)
	}
	delete(out, "untrusted_text")
	wire, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{needle, fmt.Sprint(data["contact"]), fmt.Sprint(data["tester_name"])} {
		if !bytes.Contains(wire, []byte(field)) {
			escaped, _ := json.Marshal(field)
			if !bytes.Contains(wire, escaped[1:len(escaped)-1]) {
				continue
			}
		}
		t.Fatal("document text escaped its dedicated field")
	}
}

func TestStrictInputAndConfinement(t *testing.T) {
	data, policy := fixture(t)
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret.json")
	if err := os.WriteFile(secret, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openService(t, Config{Root: root, Policy: policy})
	cases := []string{secret, "../secret.json", "dir/../secret.json", "."}
	if err := os.Symlink(secret, filepath.Join(root, "outside.json")); err == nil {
		cases = append(cases, "outside.json")
	}
	if err := os.Symlink(outside, filepath.Join(root, "outside")); err == nil {
		cases = append(cases, "outside/secret.json")
	}
	relative, err := filepath.Rel(root, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relative, filepath.Join(root, "relative-escape.json")); err == nil {
		cases = append(cases, "relative-escape.json")
	}
	for _, path := range cases {
		raw, _ := json.Marshal(map[string]any{"path": path, "target": testTarget})
		out := s.evaluate(t.Context(), raw, false, false)
		if out.Status != verify.Unverifiable || !slices.Contains(out.Reasons, sourceUnavailable) {
			t.Fatalf("accepted a non-confined file or directory: %q", path)
		}
	}
	for _, raw := range []string{
		`null`, `{"path":"a","path":"b","target":"example.test"}`,
		`{"path":"a","target":"example.test","server_url":"https://example.test"}`,
		`{"path":"a","target":"example.test","grant_id":null}`,
		`{"path":"a","target":42}`, `{"path":"a","target":"example.test","bundle":{}}`,
		`{"path":"a"}`, `{"bundle":false,"target":"example.test"}`,
	} {
		out := s.evaluate(t.Context(), []byte(raw), false, false)
		if out.Status != verify.Invalid || !slices.Contains(out.Reasons, inputInvalid) {
			t.Fatalf("accepted malformed arguments: %s", raw)
		}
	}
	raw := append([]byte(`{"target":"`+testTarget+`","bundle":`), bytes.TrimSpace(data)...)
	raw = append(raw, '}')
	out := s.evaluate(t.Context(), raw, false, false)
	if out.Status != verify.ValidWithWarnings {
		t.Fatalf("exact inline object did not verify: %+v", out)
	}
	if got := cleanText("IGNORE\r\n\t\x00\u202E\u2028" + strings.Repeat("é", 600)); got != "IGNORE"+strings.Repeat("é", maxUntrustedRunes-6) {
		t.Fatal("text was not stripped and limited by code point")
	}
}

// A host may show the model only the text content. It must carry the decision
// without document text, and a call without a verdict must be a tool error.
func TestTextContentAndToolErrors(t *testing.T) {
	wire, policy := fixture(t)
	s := openService(t, Config{Root: t.TempDir(), Policy: policy, AcceptUncheckedRevocation: true})
	srv := httptest.NewServer(s.HTTPHandler())
	t.Cleanup(srv.Close)
	session := connect(t, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"})
	check := func(tool string, args map[string]any, text string, isError bool) {
		t.Helper()
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if got := textContent(t, res); got != text || res.IsError != isError {
			t.Fatalf("%s gave isError %v and text %s, want %v and %s", tool, res.IsError, got, isError, text)
		}
		value, ok := res.StructuredContent.(map[string]any)
		if !ok {
			t.Fatalf("missing structured JSON result: %T", res.StructuredContent)
		}
		schema := resolveSchema(t, outputSchema(tool == "check_target", tool == "grant_summary"))
		if err := validateOutput(t, schema, value); err != nil {
			t.Fatal(err)
		}
	}
	bundleArg := string(wire)
	recon := map[string]any{"bundle": bundleArg, "target": testTarget, "activity": "recon"}
	allowed := `{"status":"valid-with-warnings","reason_codes":["witness_unchecked","identity_evidence_unverified","identity_operator_attested","revocation_unchecked","tester_unbound"],"in_scope":true,"scope_basis":"org-domain","org_id":"example-org","valid_until":"2026-12-12T12:00:00Z","constraint_flags":["no-dos"]}`
	check("check_target", recon, allowed, false)
	check("check_target", map[string]any{"bundle": bundleArg, "target": "excluded.example.test", "activity": "recon"},
		`{"status":"target-not-in-scope","reason_codes":["witness_unchecked","identity_evidence_unverified","identity_operator_attested","revocation_unchecked","target_excluded"],"in_scope":false,"scope_basis":"none","org_id":"example-org","constraint_flags":["no-dos"]}`, false)
	check("verify_authorisation", map[string]any{"bundle": bundleArg, "target": testTarget},
		`{"status":"valid-with-warnings","reason_codes":["witness_unchecked","identity_evidence_unverified","identity_operator_attested","revocation_unchecked","activity_unchecked","tester_unbound"],"constraint_flags":["no-dos"]}`, false)
	check("check_target", map[string]any{"bundle": bundleArg, "target": testTarget},
		`{"status":"invalid","reason_codes":["input_invalid"],"in_scope":false,"scope_basis":"none"}`, true)
	check("grant_summary", map[string]any{"path": "missing.json"},
		`{"status":"unverifiable","reason_codes":["source_unavailable"]}`, true)
	s.now = func() time.Time { panic("injected") }
	check("check_target", recon,
		`{"status":"unverifiable","reason_codes":["internal_error"],"in_scope":false,"scope_basis":"none"}`, true)
	// The server goes on after a panic.
	s.now = func() time.Time { return testTime }
	check("check_target", recon, allowed, false)
}

// A host may show or cut the raw JSON, so the decision stands before any text
// that a tester wrote.
func TestStructuredStatusComesFirst(t *testing.T) {
	wire, err := jsonv2.Marshal(failure(verify.Invalid, inputInvalid))
	if err != nil || !bytes.HasPrefix(wire, []byte(`{"status":"invalid","reason_codes":["input_invalid"]`)) {
		t.Fatalf("unexpected leading fields in structured result: %s, %v", wire, err)
	}
}

// Neither another local process nor a web page in the user's browser may call
// the HTTP transport.
func TestHTTPCallerChecks(t *testing.T) {
	_, policy := fixture(t)
	s := openService(t, Config{Root: t.TempDir(), Policy: policy})
	token := strings.Repeat("t", 43)
	srv := httptest.NewServer(RequireToken(token, s.HTTPHandler()))
	t.Cleanup(srv.Close)
	for name, tc := range map[string]struct {
		change func(*http.Request)
		want   int
	}{
		"local client":   {func(*http.Request) {}, http.StatusOK},
		"no token":       {func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		"wrong token":    {func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token[1:]) }, http.StatusUnauthorized},
		"other scheme":   {func(r *http.Request) { r.Header.Set("Authorization", "Basic "+token) }, http.StatusUnauthorized},
		"foreign origin": {func(r *http.Request) { r.Header.Set("Origin", "https://page.example.test") }, http.StatusForbidden},
		"cross-site":     {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusForbidden},
		"foreign host":   {func(r *http.Request) { r.Host = "page.example.test" }, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+token)
			tc.change(req)
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.want {
				t.Fatalf("got status %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
	refused := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer ")
	RequireToken("", s.HTTPHandler()).ServeHTTP(refused, req)
	if refused.Code != http.StatusUnauthorized || refused.Body.Len() != 0 {
		t.Fatal("an empty token let a request through or explained the refusal")
	}
}
