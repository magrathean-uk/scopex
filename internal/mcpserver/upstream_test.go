package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/verify"
)

type statusMode int32

const (
	statusSigned statusMode = iota
	statusUnsigned
	statusLegacy
	statusFailing
	statusForged
)

// TestLiveScopexProtocol drives the MCP client against a protocol fixture of
// POST /v1/revocation-status (docs/WIRE.md, "Signed revocation status") backed
// by a real log, plus the nonce and proof endpoints.
func TestLiveScopexProtocol(t *testing.T) {
	f := makeLogFixture(t)
	_, policy := fixture(t)
	b := f.bundle
	wire := f.wire
	nonce, err := verify.NewTesterNonce()
	if err != nil {
		t.Fatal(err)
	}
	tester := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	live := verify.StoreRevocations{Store: f.db, LogOrigin: testOrigin, LogSignerKey: f.logKey, Now: func() time.Time { return testTime }}
	// Same origin, different key: a well-formed answer the pinned key did not sign.
	forgedSigner, _, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{9}, 32)), testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	forged := verify.StoreRevocations{Store: f.db, LogOrigin: testOrigin, LogSignerKey: forgedSigner, Now: func() time.Time { return testTime }}
	var proofCount, statusChecks atomic.Int64
	var mode atomic.Int32
	var refuseProof atomic.Bool
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		wantsAuth := strings.HasSuffix(r.URL.Path, "/bundle")
		if wantsAuth && r.Header.Get("Authorization") != "Bearer "+token || !wantsAuth && r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected authentication", 401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/grants/" + b.Grant.GrantID + "/bundle", "GET /v1/grants/BAAAAAAAAAAAAAAAAAAAAAAAAA/bundle":
			// The second route deliberately returns a bundle for a different ID.
			w.Write(wire)
		case "POST " + revocationStatusPath:
			statusChecks.Add(1)
			data, _ := io.ReadAll(r.Body)
			q, err := verify.DecodeRevocationQuery(data)
			if err != nil || q.OrgID != b.Grant.OrgID || q.GrantDigest != f.digest || !slices.Equal(q.SignerKeyIDs, []string{"signer-1"}) {
				http.Error(w, "bad query", 400)
				return
			}
			source := live
			if statusMode(mode.Load()) == statusForged {
				source = forged
			}
			status, err := source.LookupRevocations(r.Context(), q)
			if err != nil {
				http.Error(w, "lookup failed", 500)
				return
			}
			switch statusMode(mode.Load()) {
			case statusUnsigned:
				status.NotRevoked = ""
			case statusLegacy:
				fmt.Fprint(w, `{"revoked_at":null}`)
				return
			case statusFailing:
				http.Error(w, "unavailable", 503)
				return
			}
			out, _ := canon.Marshal(status)
			w.Write(out)
		case "GET /v1/verify/nonce":
			json.NewEncoder(w).Encode(map[string]any{"nonce": nonce[:], "expires_at": testTime.Add(5 * time.Minute)})
		case "POST /v1/verify":
			var received struct {
				Bundle jsontext.Value `json:"bundle"`
				Target string         `json:"target"`
				Proof  struct {
					Nonce     []byte `json:"nonce"`
					Signature []byte `json:"signature"`
				} `json:"tester_proof"`
			}
			var data json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil ||
				canon.Decode(data, &received) != nil || (received.Target != testTarget && received.Target != "https://ok.example.test/status") ||
				!bytes.Equal(received.Bundle, bytes.TrimSpace(wire)) ||
				!bytes.Equal(received.Proof.Nonce, nonce[:]) ||
				!ed25519.Verify(b.Grant.Tester.PublicKey, verify.TesterMessage(nonce), received.Proof.Signature) {
				http.Error(w, "invalid proof", 400)
				return
			}
			proofCount.Add(1)
			if refuseProof.Load() {
				json.NewEncoder(w).Encode(verify.Verdict{V: verify.VerdictVersion, Status: verify.Invalid, Reasons: []verify.Reason{verify.TesterProofInvalid}})
			} else {
				json.NewEncoder(w).Encode(verify.Verdict{V: verify.VerdictVersion, Status: verify.Valid, TesterBound: true})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(remote.Close)

	policy.RequireTester = true // The command's default whenever a server URL is configured.
	s := openService(t, Config{Root: t.TempDir(), Policy: policy, TesterKey: tester, ServerURL: remote.URL, ServerToken: token})
	http := httptest.NewServer(s.HTTPHandler())
	t.Cleanup(http.Close)
	session := connect(t, &mcp.StreamableClientTransport{Endpoint: http.URL + "/mcp"})
	byID := map[string]any{"grant_id": b.Grant.GrantID, "server_url": remote.URL, "target": testTarget, "activity": "recon"}

	// A signed, verified status renews freshness and authorises with a bound tester.
	out := call(t, session, "check_target", byID)
	assertStatus(t, out, verify.Valid, "")
	if out["tester_bound"] != true || out["in_scope"] != true || proofCount.Load() != 1 || statusChecks.Load() != 1 {
		t.Fatalf("signed status did not authorise a bound tester once: %+v (status checks %d)", out, statusChecks.Load())
	}
	if slices.Contains(out["reason_codes"].([]any), any(string(verify.RevocationUnchecked))) {
		t.Fatal("reported offline revocation while online")
	}

	// F4: unsigned, legacy, failing or wrongly signed answers are reported and never in scope.
	for _, m := range []statusMode{statusUnsigned, statusLegacy, statusFailing, statusForged} {
		mode.Store(int32(m))
		out = call(t, session, "check_target", byID)
		assertStatus(t, out, verify.ValidWithWarnings, verify.RevocationUnverified)
		if out["in_scope"] != false {
			t.Fatalf("mode %d: unverified revocation answer authorised the target: %+v", m, out)
		}
	}
	mode.Store(int32(statusSigned))

	// F6: a refused proof under require-tester is tester-unbound and not in scope.
	refuseProof.Store(true)
	out = call(t, session, "check_target", byID)
	assertStatus(t, out, verify.TesterNotBound, verify.TesterProofRequired)
	if out["tester_bound"] != false || out["in_scope"] != false {
		t.Fatal("reported binding after the server refused the proof")
	}
	refuseProof.Store(false)

	// The fixture refuses the proof if the query of a URL target reaches it.
	withQuery := maps.Clone(byID)
	withQuery["target"] = "https://ok.example.test/status?session=made-up"
	out = call(t, session, "check_target", withQuery)
	if out["tester_bound"] != true || out["in_scope"] != true {
		t.Fatalf("a URL target with a query was not authorised: %+v", out)
	}

	mismatch := call(t, session, "verify_authorisation", map[string]any{"grant_id": "BAAAAAAAAAAAAAAAAAAAAAAAAA", "server_url": remote.URL, "target": testTarget})
	assertStatus(t, mismatch, verify.Invalid, grantIDMismatch)
	mismatch = call(t, session, "verify_authorisation", map[string]any{"grant_id": b.Grant.GrantID, "server_url": "https://wrong.example.test", "target": testTarget})
	assertStatus(t, mismatch, verify.Unverifiable, serverMismatch)

	// A proved revocation from the signed status denies before any tester proof.
	before := proofCount.Load()
	f.revoke(t, testTime.Add(-time.Second))
	out = call(t, session, "check_target", byID)
	assertStatus(t, out, verify.Revoked, verify.GrantRevoked)
	if out["in_scope"] != false || out["tester_bound"] != false || proofCount.Load() != before {
		t.Fatal("revoked verification requested tester proof or authorised the target")
	}
}

func TestUpstreamBounds(t *testing.T) {
	var otherCalls atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		otherCalls.Add(1)
	}))
	t.Cleanup(other.Close)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case "/large":
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat("x", 1025))
		case "/slow":
			<-r.Context().Done()
		}
	}))
	t.Cleanup(remote.Close)
	u, err := newUpstream(remote.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.client.CloseIdleConnections)
	for _, route := range []string{"/redirect", "/large"} {
		if _, err := u.request(t.Context(), http.MethodGet, route, route, nil, 1024, false); err == nil {
			t.Fatalf("accepted an unbounded or redirected response: %s", route)
		}
	}
	if otherCalls.Load() != 0 {
		t.Fatal("followed an upstream redirect")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := u.request(ctx, http.MethodGet, "/slow", "/slow", nil, 1024, false); err == nil {
		t.Fatal("accepted a request which exceeded its deadline")
	}
}

func TestOriginPin(t *testing.T) {
	for _, raw := range []string{
		"http://example.test", "http://localhost", "https://example.test/extra", "https://example.test/?",
		"https://example.test/#", "https://user@example.test", "file:///etc/passwd", "http://127.0.0.1:0",
		"https://example.test:bad", "https://example.test%2etest", "http://[::1%25eth0]",
	} {
		if _, err := origin(raw); err == nil {
			t.Errorf("accepted invalid origin %q", raw)
		}
	}
	for raw, expected := range map[string]string{
		"https://Example.TEST.:443/": "https://example.test",
		"http://127.0.0.1:8080":      "http://127.0.0.1:8080",
		"http://[::1]:8080":          "http://[::1]:8080",
	} {
		if actual, err := origin(raw); err != nil || actual != expected {
			t.Errorf("origin %q yielded %q, %v", raw, actual, err)
		}
	}
}
