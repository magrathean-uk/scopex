package monitor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const testOrigin = "example.test/log"

var baseTime = time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

func openTestLog(t *testing.T) (*store.SQLite, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log.sqlite")
	log, err := store.OpenSQLite(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log, path
}

func logKeys(t *testing.T) (string, string) {
	t.Helper()
	private, public, err := tlog.GenerateKey(testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func publish(t *testing.T, s store.Store, private string, at time.Time, change func(store.Writer) error) {
	t.Helper()
	err := s.Update(t.Context(), func(w store.Writer) error {
		if err := change(w); err != nil {
			return err
		}
		_, signed, err := tlog.NewCheckpoint(w, testOrigin, private, at)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func register(w store.Writer, org string) error {
	evidence := []byte("test identity for " + org)
	_, err := w.RegisterOrg(tlog.Entry{
		Type: tlog.OrgRegister, OrgID: org, Domains: []string{org + ".example.test"},
		Method: tlog.DNS, Level: tlog.DomainControl, EvidenceDigest: canon.Sum(evidence),
	}, evidence)
	return err
}

func addInitialLog(t *testing.T, s store.Store, private string) (tlog.Entry, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("monitor signing fixture"))
	key := ed25519.NewKeyFromSeed(seed[:])
	add := tlog.Entry{
		Type: tlog.KeyAdd, OrgID: "alpha", KeyID: "signer",
		PublicKey: key.Public().(ed25519.PublicKey), Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: baseTime,
	}
	publish(t, s, private, baseTime, func(w store.Writer) error {
		for _, org := range []string{"alpha", "beta"} {
			if err := register(w, org); err != nil {
				return err
			}
		}
		other := add
		other.OrgID = "beta"
		if _, err := w.AddKey(other); err != nil {
			return err
		}
		_, err := w.AddKey(add)
		return err
	})
	return add, key
}

func issueTestGrant(t *testing.T, log *store.SQLite, private string, key tlog.Entry, signer ed25519.PrivateKey) grant.Grant {
	t.Helper()
	at := baseTime.Add(time.Minute)
	draft, err := grant.New(grant.Grant{
		OrgID: "alpha", OrgDomains: []string{"alpha.example.test"},
		Tester:    grant.Tester{Name: "Test tester", PublicKey: key.PublicKey},
		Targets:   []grant.Target{{Selector: grant.Selector{Type: grant.Domain, Domain: "alpha.example.test"}}},
		NotBefore: at, NotAfter: at.Add(time.Hour), Contact: "soc@alpha.example.test", Activities: []grant.Activity{grant.Recon},
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := draft.Digest()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := sig.Sign(key.KeyID, signer, digest)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, log, private, at, func(w store.Writer) error {
		_, err := w.IssueGrant(draft, []sig.Envelope{envelope}, sig.WebAuthnPolicy{})
		return err
	})
	return draft
}

func revokeTestGrantAndKey(t *testing.T, log *store.SQLite, private string, key tlog.Entry, signer ed25519.PrivateKey, g grant.Grant) {
	t.Helper()
	at := baseTime.Add(2 * time.Minute)
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	intent, err := tlog.RevocationDigest(g.OrgID, digest, at)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign(key.KeyID, signer, intent)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, log, private, at, func(w store.Writer) error {
		_, err := w.RevokeGrant(tlog.Entry{Type: tlog.GrantRevoke, OrgID: g.OrgID, GrantDigest: digest,
			RevokedAt: at, RevocationSignature: &signature}, sig.WebAuthnPolicy{})
		if err != nil {
			return err
		}
		key.Type, key.RevokedAt = tlog.KeyRevoke, at
		_, err = w.RevokeKey(key)
		return err
	})
}

// publicLog mirrors the documented Scopex server contract over a real store.
func publicLog(active func() *store.SQLite, key string, alter func(http.ResponseWriter, *http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if alter != nil && alter(w, req) {
			return
		}
		query := req.URL.Query()
		number := func(s string) int64 {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return -1
			}
			return n
		}
		var body []byte
		err := active().View(req.Context(), func(r store.Reader) error {
			var value any
			switch req.URL.Path {
			case "/v1/log/checkpoints/latest":
				cp, err := r.LatestCheckpoint()
				if err != nil {
					return err
				}
				value = map[string]any{"size": cp.Head.Size, "checkpoint": string(cp.Signed), "log_public_key": key, "extras": cp.Extras}
			case "/v1/log/proofs/consistency":
				proof, err := tlog.ProveConsistency(r, number(query.Get("from")), number(query.Get("to")))
				if err != nil {
					return err
				}
				if proof.Hashes == nil {
					proof.Hashes = []tlog.Hash{}
				}
				value = proof
			case "/v1/log/proofs/inclusion":
				proof, err := tlog.ProveInclusion(r, number(query.Get("size")), number(query.Get("index")))
				if err != nil {
					return err
				}
				if proof.Hashes == nil {
					proof.Hashes = []tlog.Hash{}
				}
				value = proof
			default:
				text, ok := strings.CutPrefix(req.URL.Path, "/v1/log/entries/")
				if !ok {
					return store.ErrNotFound
				}
				var err error
				body, err = r.Leaf(number(text))
				return err
			}
			var err error
			body, err = canon.Marshal(value)
			return err
		})
		if err != nil {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
}

func TestMonitorFollowsAndResumesAllOrganisationEvents(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	key, signer := addInitialLog(t, log, private)
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	cfg := Config{Server: server.URL, Domain: "ALPHA.EXAMPLE.TEST.", LogPublicKey: public,
		StatePath: filepath.Join(t.TempDir(), "state.json")}
	var events []Event
	emit := func(_ context.Context, event Event) error {
		events = append(events, event)
		return nil
	}
	w, err := Open(cfg, emit)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	g := issueTestGrant(t, log, private, key, signer)
	revokeTestGrantAndKey(t, log, private, key, signer, g)

	// Reopen after the first poll, following the original organisation binding.
	w, err = Open(cfg, emit)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []tlog.EntryType{tlog.KeyAdd, tlog.GrantIssue, tlog.GrantRevoke, tlog.KeyRevoke}
	if len(events) != len(want) {
		t.Fatalf("wrong number of matching events: %d", len(events))
	}
	for i, event := range events {
		if event.Index != int64(i+3) || event.Entry.OrgID != "alpha" || event.Entry.Type != want[i] {
			t.Fatalf("unexpected event %d: %v", i, event)
		}
	}
	if w.state.Cursor != 7 || w.state.OrgID != "alpha" {
		t.Fatal("cursor or domain binding not recorded")
	}
	if files, err := os.ReadDir(filepath.Dir(cfg.StatePath)); err != nil || len(files) != 1 || files[0].Name() != "state.json" {
		t.Fatalf("monitor left extra state files: %v %v", files, err)
	}
	cfg.Domain = "beta.example.test"
	if _, err := Open(cfg, emit); err == nil {
		t.Fatal("accepted a cursor belonging to a different selector")
	}
}

func TestMonitorRejectsForksAndRollback(t *testing.T) {
	for _, scenario := range []struct {
		name string
		orgs []string
	}{
		{"same-size fork", []string{"alpha", "fork"}},
		{"growing fork", []string{"alpha", "fork", "third"}},
		{"rollback", []string{"alpha"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			log, _ := openTestLog(t)
			wrong, _ := openTestLog(t)
			private, public := logKeys(t)
			makeLog := func(s *store.SQLite, orgs []string) {
				publish(t, s, private, baseTime, func(w store.Writer) error {
					for _, org := range orgs {
						if err := register(w, org); err != nil {
							return err
						}
					}
					return nil
				})
			}
			makeLog(log, []string{"alpha", "beta"})
			makeLog(wrong, scenario.orgs)
			var active atomic.Pointer[store.SQLite]
			active.Store(log)
			server := httptest.NewServer(publicLog(active.Load, public, nil))
			defer server.Close()
			cfg := Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")}
			emit := func(context.Context, Event) error { return errors.New("unexpected event") }
			w, err := Open(cfg, emit)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(cfg.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			active.Store(wrong)
			w, err = Open(cfg, emit)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Poll(t.Context()); !errors.Is(err, ErrInconsistent) {
				t.Fatalf("inconsistent public log was accepted: %v", err)
			}
			after, err := os.ReadFile(cfg.StatePath)
			if err != nil || !slices.Equal(before, after) {
				t.Fatal("inconsistent checkpoint replaced the last verified view")
			}
		})
	}
}

func TestMonitorAuthenticatesEntryBeforeDelivery(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	key, _ := addInitialLog(t, log, private)
	var tamper atomic.Bool
	tamper.Store(true)
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public,
		func(w http.ResponseWriter, req *http.Request) bool {
			if !tamper.Load() || req.URL.Path != "/v1/log/entries/3" {
				return false
			}
			fake := key
			fake.KeyID = "forged-signer"
			raw, err := fake.Canonical()
			if err != nil {
				t.Error(err)
				return false
			}
			w.Write(raw)
			return true
		}))
	defer server.Close()
	cfg := Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")}
	var delivered int
	failDelivery := true
	emit := func(_ context.Context, e Event) error {
		if e.Entry.KeyID != key.KeyID {
			t.Fatalf("unproved entry delivered: %v", e)
		}
		if failDelivery {
			return ErrUnavailable
		}
		delivered++
		return nil
	}
	w, err := Open(cfg, emit)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(t.Context()); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("invalid inclusion accepted: %v", err)
	}
	tamper.Store(false)
	if err := w.Poll(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected retryable delivery failure: %v", err)
	}
	w, err = Open(cfg, emit)
	if err != nil {
		t.Fatal(err)
	}
	failDelivery = false
	if err := w.Poll(t.Context()); err != nil || delivered != 1 {
		t.Fatalf("did not re-deliver unacknowledged event: %d %v", delivered, err)
	}
}

func TestWebhookUsesStableIdentityAndRejectsRedirects(t *testing.T) {
	var (
		mu  sync.Mutex
		ids []string
	)
	key := "synthetic"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil || !strings.Contains(string(body), key) || r.Method != http.MethodPost {
			t.Error("did not receive canonical webhook event")
		}
		mu.Lock()
		defer mu.Unlock()
		ids = append(ids, r.Header.Get("Idempotency-Key"))
		if len(ids) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	hook, err := Webhook(server.URL + "/notify?token=hidden")
	if err != nil {
		t.Fatal(err)
	}
	event := Event{Origin: testOrigin, Index: 3, Entry: tlog.Entry{Type: tlog.KeyAdd, OrgID: "alpha", KeyID: key}}
	if err := hook(t.Context(), event); !errors.Is(err, ErrUnavailable) || strings.Contains(fmt.Sprint(err), "hidden") {
		t.Fatalf("wrong webhook error: %v", err)
	}
	err = hook(t.Context(), event)
	mu.Lock()
	retried := len(ids) == 2 && ids[0] != "" && ids[0] == ids[1]
	mu.Unlock()
	if err != nil || !retried {
		t.Fatalf("webhook retry did not use the same identity: %v", err)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, server.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	hook, err = Webhook(redirect.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = hook(t.Context(), event)
	mu.Lock()
	redirected := len(ids) != 2
	mu.Unlock()
	if err == nil || redirected {
		t.Fatal("webhook followed an untrusted redirect")
	}
}

func TestMonitorAcceptsMaximumOpaqueCheckpointExtras(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	publish(t, log, private, baseTime, func(store.Writer) error { return nil })
	if err := log.Update(t.Context(), func(w store.Writer) error {
		cp, err := w.LatestCheckpoint()
		if err != nil {
			return err
		}
		extras := tlog.Extras{Cosignatures: make([][]byte, 32), TimestampProof: make([]byte, 256<<10)}
		for i := range extras.Cosignatures {
			extras.Cosignatures[i] = make([]byte, tlog.MaxCheckpointBytes)
		}
		return w.SaveCheckpoint(cp.Signed, extras)
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	m, err := Open(Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")},
		func(context.Context, Event) error { return errors.New("unexpected event") })
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Poll(t.Context()); err != nil {
		t.Fatalf("monitor rejected a checkpoint with valid-sized opaque extras: %v", err)
	}
}
