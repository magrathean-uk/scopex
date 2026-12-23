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
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/remote"
	"github.com/magrathean-uk/scopex/internal/tlog"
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

// countedKeys is a DNS check that finds every key.
type countedKeys struct {
	listedKeys
	calls atomic.Int64
}

func (k *countedKeys) VerifyKeys(ctx context.Context, org tlog.Entry, keys []canon.Digest) verify.KeyIdentityResult {
	k.calls.Add(1)
	return k.listedKeys.VerifyKeys(ctx, org, keys)
}

// signedByOther signs a status again with another key for the same origin: a
// well-formed answer that the pinned key did not sign.
func signedByOther(t *testing.T, status verify.RevocationStatus, q verify.RevocationQuery, verifierKey string) verify.RevocationStatus {
	t.Helper()
	private, _, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{9}, 32)), testOrigin)
	if err != nil {
		t.Error(err)
	}
	signer, err := note.NewSigner(private)
	if err != nil {
		t.Error(err)
	}
	sign := func(text string) string {
		signed, err := note.Sign(&note.Note{Text: text}, signer)
		if err != nil {
			t.Error(err)
		}
		return string(signed)
	}
	head, err := tlog.VerifyCheckpoint([]byte(status.Checkpoint), testOrigin, verifierKey)
	if err != nil {
		t.Error(err)
	}
	text, _, _ := strings.Cut(status.Checkpoint, "\n\n")
	status.Checkpoint = sign(text + "\n")
	absence, err := verify.AbsenceNote(status.Checkpoint, head.Size, q, true, q.SignerKeyIDs)
	if err != nil {
		t.Error(err)
	}
	status.NotRevoked = sign(absence)
	return status
}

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
	live := evidence.Revocations{Store: f.db, Signer: f.log, Now: func() time.Time { return testTime }}
	var proofCount, statusChecks atomic.Int64
	var nonceStatus, nonceExpiry atomic.Int64
	nonceExpiry.Store(int64(5 * time.Minute))
	var audience string
	var mode atomic.Int32
	var refuseProof atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		case "POST " + remote.RevocationStatusPath:
			statusChecks.Add(1)
			data, _ := io.ReadAll(r.Body)
			q, err := verify.DecodeRevocationQuery(data)
			if err != nil || q.OrgID != b.Grant.OrgID || q.GrantDigest != f.digest || !slices.Equal(q.SignerKeyIDs, []string{"signer-1"}) {
				http.Error(w, "bad query", 400)
				return
			}
			status, err := live.LookupRevocations(r.Context(), q)
			if err != nil {
				http.Error(w, "lookup failed", 500)
				return
			}
			switch statusMode(mode.Load()) {
			case statusUnsigned:
				status.NotRevoked = ""
			case statusForged:
				status = signedByOther(t, status, q, policy.LogVerifierKey)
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
			if code := nonceStatus.Load(); code != 0 {
				http.Error(w, "no nonce", int(code))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"nonce": nonce[:], "expires_at": testTime.Add(time.Duration(nonceExpiry.Load()))})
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
			// The proof counts only for this server, this grant and this target.
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil ||
				canon.Decode(data, &received) != nil || (received.Target != testTarget && received.Target != "https://ok.example.test/status") ||
				!bytes.Equal(received.Bundle, bytes.TrimSpace(wire)) ||
				!bytes.Equal(received.Proof.Nonce, nonce[:]) ||
				!verify.VerifyTesterProof(b.Grant.Tester.PublicKey, verify.TesterProof{ExpectedNonce: nonce, Audience: audience,
					Signature: received.Proof.Signature}, f.digest, received.Target) {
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
	t.Cleanup(server.Close)
	audience = server.URL

	keys := &countedKeys{}
	policy.KeyIdentity = keys
	policy.RequireTester = true // The command's default whenever a server URL is configured.
	s := openService(t, Config{Root: t.TempDir(), Policy: policy, TesterKey: tester, ServerURL: server.URL, ServerToken: token})
	http := httptest.NewServer(s.HTTPHandler())
	t.Cleanup(http.Close)
	session := connect(t, &mcp.StreamableClientTransport{Endpoint: http.URL + "/mcp"})
	byID := map[string]any{"grant_id": b.Grant.GrantID, "server_url": server.URL, "target": testTarget, "activity": "recon"}

	// A signed, verified status renews freshness and authorises with a bound tester.
	out := call(t, session, "check_target", byID)
	assertStatus(t, out, verify.Valid, "")
	if out["tester_bound"] != true || out["in_scope"] != true || proofCount.Load() != 1 || statusChecks.Load() != 1 || keys.calls.Load() != 1 {
		t.Fatalf("signed status did not authorise a bound tester once: %+v (status checks %d, DNS checks %d)", out, statusChecks.Load(), keys.calls.Load())
	}
	if slices.Contains(out["reason_codes"].([]any), any(string(verify.RevocationUnchecked))) {
		t.Fatal("reported offline revocation while online")
	}

	// Unsigned, legacy, failing or wrongly signed answers are reported and never in scope.
	for _, m := range []statusMode{statusUnsigned, statusLegacy, statusFailing, statusForged} {
		mode.Store(int32(m))
		out = call(t, session, "check_target", byID)
		assertStatus(t, out, verify.ValidWithWarnings, verify.RevocationUnverified)
		if out["in_scope"] != false {
			t.Fatalf("mode %d: unverified revocation answer authorised the target: %+v", m, out)
		}
	}
	mode.Store(int32(statusSigned))

	// Without a proof nothing is in scope, and the result says why there is none.
	for name, tc := range map[string]struct {
		status  int
		expiry  time.Duration
		refused bool
		cause   verify.Reason
	}{
		"rate limit":        {status: 429, cause: testerProofRateLimited},
		"server down":       {status: 503, cause: testerProofUnavailable},
		"no such route":     {status: 404, cause: testerProofRefused},
		"refused proof":     {expiry: 5 * time.Minute, refused: true, cause: testerProofRefused},
		"server clock fast": {expiry: 10*time.Minute + time.Second, cause: testerProofClock},
		"server clock slow": {expiry: 0, cause: testerProofClock},
		"four minutes fast": {expiry: 9 * time.Minute},
		"four minutes slow": {expiry: time.Minute},
	} {
		nonceStatus.Store(int64(tc.status))
		nonceExpiry.Store(int64(tc.expiry))
		refuseProof.Store(tc.refused)
		out = call(t, session, "check_target", byID)
		if err := validateOutput(t, resolveSchema(t, outputSchema(true, false)), out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tc.cause == "" {
			if out["in_scope"] != true || out["tester_bound"] != true {
				t.Fatalf("%s: a small clock difference denied: %+v", name, out)
			}
			continue
		}
		assertStatus(t, out, verify.TesterNotBound, verify.TesterProofRequired)
		assertStatus(t, out, verify.TesterNotBound, tc.cause)
		if out["tester_bound"] != false || out["in_scope"] != false {
			t.Fatalf("%s: authorised without a proof: %+v", name, out)
		}
	}
	nonceStatus.Store(0)
	nonceExpiry.Store(int64(5 * time.Minute))
	refuseProof.Store(false)

	// The fixture refuses the proof if the query of a URL target reaches it.
	withQuery := maps.Clone(byID)
	withQuery["target"] = "https://ok.example.test/status?session=made-up"
	out = call(t, session, "check_target", withQuery)
	if out["tester_bound"] != true || out["in_scope"] != true {
		t.Fatalf("a URL target with a query was not authorised: %+v", out)
	}

	mismatch := call(t, session, "verify_authorisation", map[string]any{"grant_id": "BAAAAAAAAAAAAAAAAAAAAAAAAA", "server_url": server.URL, "target": testTarget})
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
