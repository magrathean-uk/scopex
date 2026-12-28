package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/remote"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// largestLists gives a grant the most targets and exclusions, all on one host
// with the longest possible name. Every exclusion lies below the root of that
// host and has the longest path, in characters that JSON escapes.
func largestLists(g *grant.Grant) {
	label := strings.Repeat("a", 63) + "."
	host := (label + label + label + label)[:253-len(".example.test")] + ".example.test"
	g.Tester.Name, g.Contact, g.Notes = strings.Repeat(`"`, 200), strings.Repeat(`"`, 320), strings.Repeat(`"`, grant.MaxNotes)
	g.Targets, g.Exclusions = nil, nil
	for i := range grant.MaxTargets {
		g.Targets = append(g.Targets, grant.Target{Basis: grant.OrgDomain,
			Selector: grant.Selector{Type: grant.URL, Scheme: "https", Host: host, Port: 10443, PathPrefix: "/"}})
		path := fmt.Sprintf("/%03d", i)
		g.Exclusions = append(g.Exclusions, grant.Selector{Type: grant.URL, Scheme: "https", Host: host, Port: 10443,
			PathPrefix: path + strings.Repeat(`"`, 2048-len(path))})
	}
}

// A tester proof counts whenever the server's verdict is one that the wire
// format allows, however long its lists are. An answer over the limit does not.
func TestVerdictSizes(t *testing.T) {
	small, large := makeLogFixture(t), makeLogFixture(t, largestLists)
	largeTarget := "https://" + large.bundle.Grant.Targets[0].Host + ":10443/"
	for name, tc := range map[string]struct {
		fixture logFixture
		target  string
		padTo   int // spaces after the verdict make the answer this long
		bound   bool
	}{
		"normal":         {small, testTarget, 0, true},
		"longest lists":  {large, largeTarget, 0, true},
		"at the limit":   {small, testTarget, maxVerdictBytes, true},
		"over the limit": {small, testTarget, maxVerdictBytes + 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := tc.fixture
			_, policy := fixture(t)
			live := evidence.Revocations{Store: f.db, Signer: f.log, Now: func() time.Time { return testTime }}
			nonce, err := verify.NewTesterNonce()
			if err != nil {
				t.Fatal(err)
			}
			var audience string
			var answered int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				var answer []byte
				switch r.URL.Path {
				case remote.RevocationStatusPath:
					q, err := verify.DecodeRevocationQuery(body)
					if err != nil {
						t.Error(err)
					}
					status, err := live.LookupRevocations(r.Context(), q)
					if err != nil {
						t.Error(err)
					}
					answer, _ = canon.Marshal(status)
				case "/v1/verify/nonce":
					answer, _ = json.Marshal(map[string]any{"nonce": nonce[:], "expires_at": testTime.Add(5 * time.Minute)})
				case "/v1/verify":
					var in struct {
						Bundle jsontext.Value `json:"bundle"`
						Target string         `json:"target"`
						Proof  struct {
							Nonce     []byte `json:"nonce"`
							Signature []byte `json:"signature"`
						} `json:"tester_proof"`
					}
					if err := canon.Decode(body, &in); err != nil {
						t.Error(err)
					}
					server := policy
					server.RevocationStatus = live
					verdict := verify.VerifyBytes(r.Context(), in.Bundle, in.Target, testTime, server,
						&verify.TesterProof{ExpectedNonce: nonce, Audience: audience, Signature: in.Proof.Signature})
					if verdict.Status != verify.Valid || !verdict.TesterBound {
						t.Errorf("the server's own verdict is %s %v", verdict.Status, verdict.Reasons)
					}
					answer, _ = canon.Marshal(verdict)
					answer = append(answer, bytes.Repeat([]byte(" "), max(0, tc.padTo-len(answer)))...)
					answered = len(answer)
				}
				w.Write(answer)
			}))
			t.Cleanup(server.Close)
			audience = server.URL

			policy.RequireTester = true
			s := openService(t, Config{Root: t.TempDir(), Policy: policy, ServerURL: server.URL,
				TesterKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))})
			args, err := json.Marshal(map[string]any{"bundle": string(f.wire), "target": tc.target, "activity": "recon"})
			if err != nil {
				t.Fatal(err)
			}
			out := s.evaluate(t.Context(), args, true, false)
			if allowed, _ := s.decide(out); allowed != tc.bound || out.TesterBound != tc.bound ||
				slices.Contains(out.Reasons, testerProofUnavailable) == tc.bound {
				t.Errorf("after an answer of %d bytes: in scope %v, tester bound %v, %s %v", answered, allowed, out.TesterBound, out.Status, out.Reasons)
			}
			if tc.padTo != 0 && answered != tc.padTo {
				t.Errorf("the answer had %d bytes, want %d", answered, tc.padTo)
			}
			if tc.target == largeTarget && (len(out.ExcludedSelectors) != grant.MaxTargets || answered < 2<<20) {
				t.Errorf("the fixture is not the largest verdict: %d bytes, %d exclusions", answered, len(out.ExcludedSelectors))
			}
		})
	}
}

// An interrupted extraction says nothing about the PDF, so it must not be
// reported like a PDF that was read and refused.
func TestInterruptedExtraction(t *testing.T) {
	wire, policy := fixture(t)
	pdf, err := pdfcarrier.Build(t.Context(), wire, "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, data := range map[string][]byte{"good.pdf": pdf, "broken.pdf": pdf[:len(pdf)/2]} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := openService(t, Config{Root: root, Policy: policy, AcceptUncheckedRevocation: true})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()

	for name, tc := range map[string]struct {
		ctx    context.Context
		file   string
		status verify.Status
		reason verify.Reason
		failed bool
	}{
		"read":        {t.Context(), "good.pdf", verify.ValidWithWarnings, verify.RevocationUnchecked, false},
		"invalid":     {t.Context(), "broken.pdf", verify.Invalid, carrierInvalid, true},
		"cancelled":   {cancelled, "good.pdf", verify.Unverifiable, sourceUnavailable, true},
		"out of time": {late, "good.pdf", verify.Unverifiable, sourceUnavailable, true},
	} {
		args := fmt.Sprintf(`{"path":%q,"target":%q,"activity":"recon"}`, tc.file, testTarget)
		out := s.evaluate(tc.ctx, []byte(args), true, false)
		allowed, _ := s.decide(out)
		if out.Status != tc.status || !slices.Contains(out.Reasons, tc.reason) || out.failed != tc.failed || allowed == tc.failed {
			t.Errorf("%s: %s %v, failed %v, in scope %v", name, out.Status, out.Reasons, out.failed, allowed)
		}
	}
}
