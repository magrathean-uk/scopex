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
	log, err := store.OpenSQLite(t.Context(), path, store.Create)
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
		LogOrigin: testOrigin, OrgID: "alpha", OrgDomains: []string{"alpha.example.test"},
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
	envelope, err := sig.Sign(key.KeyID, signer, sig.PurposeGrant, digest)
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
	signature, err := sig.Sign(key.KeyID, signer, sig.PurposeRevocation, intent)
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

type viewer interface {
	View(context.Context, func(store.Reader) error) error
}

// publicLog mirrors the documented Scopex server contract over a real store.
func publicLog[S viewer](active func() S, key string, alter func(http.ResponseWriter, *http.Request) bool) http.Handler {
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
				if text, ok := strings.CutSuffix(req.URL.Path, "/anchoring"); ok {
					cp, err := r.LatestCheckpoint()
					if err != nil || text != fmt.Sprintf("/v1/log/checkpoints/%d", cp.Head.Size) {
						return store.ErrNotFound
					}
					value = map[string]any{"size": cp.Head.Size, "checkpoint": string(cp.Signed), "log_public_key": key,
						"cosignatures": cp.Extras.Cosignatures}
					break
				}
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

// openMonitor opens a monitor whose waits pass at once on its own clock.
func openMonitor(t *testing.T, cfg Config, emit Sink) *Monitor {
	t.Helper()
	m, err := Open(cfg, emit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clock := baseTime.Add(time.Hour)
	m.started = clock
	m.now = func() time.Time { return clock }
	m.wait = func(ctx context.Context, delay time.Duration) error {
		clock = clock.Add(delay)
		return ctx.Err()
	}
	return m
}

func closeMonitor(t *testing.T, m *Monitor) {
	t.Helper()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorFollowsAndResumesAllOrganisationEvents(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	key, signer := addInitialLog(t, log, private)
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	cfg := Config{Server: server.URL, Domains: []string{"ALPHA.EXAMPLE.TEST."}, LogPublicKey: public,
		StatePath: filepath.Join(t.TempDir(), "state.json")}
	var events []Event
	emit := func(_ context.Context, event Event) error {
		events = append(events, event)
		return nil
	}
	w := openMonitor(t, cfg, emit)
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	g := issueTestGrant(t, log, private, key, signer)
	revokeTestGrantAndKey(t, log, private, key, signer, g)

	// Reopen after the first poll, following the original organisation binding.
	closeMonitor(t, w)
	w = openMonitor(t, cfg, emit)
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []tlog.EntryType{tlog.OrgRegister, tlog.KeyAdd, tlog.GrantIssue, tlog.GrantRevoke, tlog.KeyRevoke}
	indexes := []int64{0, 3, 4, 5, 6}
	if len(events) != len(want) {
		t.Fatalf("wrong number of matching events: %d", len(events))
	}
	for i, event := range events {
		if event.Index != indexes[i] || event.Entry.OrgID != "alpha" || event.Entry.Type != want[i] {
			t.Fatalf("unexpected event %d: %v", i, event)
		}
	}
	if w.state.Cursor != 7 || w.state.OrgID != "alpha" {
		t.Fatal("cursor or domain binding not recorded")
	}
	if files, err := os.ReadDir(filepath.Dir(cfg.StatePath)); err != nil || len(files) != 2 ||
		files[0].Name() != "state.json" || files[1].Name() != "state.json.lock" {
		t.Fatalf("monitor left extra state files: %v %v", files, err)
	}
	cfg.Domains = []string{"beta.example.test"}
	closeMonitor(t, w)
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
			w := openMonitor(t, cfg, emit)
			if err := w.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(cfg.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			active.Store(wrong)
			closeMonitor(t, w)
			w = openMonitor(t, cfg, emit)
			accepted := w.head
			err = w.Poll(t.Context())
			if !errors.Is(err, ErrInconsistent) {
				t.Fatalf("inconsistent public log was accepted: %v", err)
			}
			after, readErr := os.ReadFile(cfg.StatePath)
			if readErr != nil || !slices.Equal(before, after) {
				t.Fatal("inconsistent checkpoint replaced the last verified view")
			}

			// Both signed checkpoints are kept and named.
			evidencePath := cfg.StatePath + conflictSuffix
			evidence, readErr := os.ReadFile(evidencePath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			var record conflictRecord
			if err := canon.Decode(evidence, &record); err != nil {
				t.Fatal(err)
			}
			saved, savedErr := tlog.VerifyCheckpoint([]byte(record.SavedCheckpoint), testOrigin, public)
			refused, refusedErr := tlog.VerifyCheckpoint([]byte(record.Checkpoint), testOrigin, public)
			if savedErr != nil || refusedErr != nil || saved != accepted || refused.Size != int64(len(scenario.orgs)) ||
				(record.Consistency == nil) != (scenario.name == "rollback") {
				t.Fatalf("wrong evidence: %v %v %+v", savedErr, refusedErr, record)
			}
			for _, want := range []string{evidencePath, describe(saved), describe(refused)} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("%q is missing from %q", want, err)
				}
			}

			// An honest view is refused too, until the evidence is moved away.
			active.Store(log)
			closeMonitor(t, w)
			w = openMonitor(t, cfg, emit)
			if err := w.Poll(t.Context()); !errors.Is(err, ErrInconsistent) || !strings.Contains(err.Error(), evidencePath) {
				t.Fatalf("unresolved conflict was passed over: %v", err)
			}
			if again, err := os.ReadFile(evidencePath); err != nil || !slices.Equal(evidence, again) {
				t.Fatal("evidence was overwritten")
			}
			if err := os.Rename(evidencePath, filepath.Join(t.TempDir(), "kept.json")); err != nil {
				t.Fatal(err)
			}
			if err := w.Poll(t.Context()); err != nil {
				t.Fatalf("could not continue after the evidence was moved: %v", err)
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
	w := openMonitor(t, cfg, emit)
	if err := w.Poll(t.Context()); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("invalid inclusion accepted: %v", err)
	}
	tamper.Store(false)
	if err := w.Poll(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected retryable delivery failure: %v", err)
	}
	closeMonitor(t, w)
	w = openMonitor(t, cfg, emit)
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
	if err := hook.Event(t.Context(), event); !errors.Is(err, ErrDelivery) || errors.Is(err, ErrUnavailable) ||
		!strings.Contains(err.Error(), "leaf 3") || strings.Contains(err.Error(), "hidden") {
		t.Fatalf("wrong webhook error: %v", err)
	}
	err = hook.Event(t.Context(), event)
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
	err = hook.Event(t.Context(), event)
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
	m := openMonitor(t, Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")},
		func(context.Context, Event) error { return errors.New("unexpected event") })
	if err := m.Poll(t.Context()); err != nil {
		t.Fatalf("monitor rejected a checkpoint with valid-sized opaque extras: %v", err)
	}
}

// registerDomains logs a registration without a key.
func registerDomains(org string, domains ...string) func(store.Writer) error {
	return func(w store.Writer) error {
		evidence := []byte("test identity for " + org)
		_, err := w.RegisterOrg(tlog.Entry{
			Type: tlog.OrgRegister, OrgID: org, Domains: domains,
			Method: tlog.DNS, Level: tlog.DomainControl, EvidenceDigest: canon.Sum(evidence),
		}, evidence)
		return err
	}
}

func addTestKey(org string) func(store.Writer) error {
	return func(w store.Writer) error {
		seed := sha256.Sum256([]byte("monitor signing fixture " + org))
		_, err := w.AddKey(tlog.Entry{
			Type: tlog.KeyAdd, OrgID: org, KeyID: "signer", Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: baseTime,
			PublicKey: ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey),
		})
		return err
	}
}

func TestMonitorReportsRelatedRegistrations(t *testing.T) {
	// "other" registers before or after "alpha", then enrols a key at leaf 3.
	for _, test := range []struct {
		name          string
		orgID         string
		domains       []string
		other         string
		otherFirst    bool
		want          []int64
		conflict      bool
		organisations int
	}{
		{"same domain", "", []string{"example.test"}, "example.test", false, []int64{0, 1, 2, 3}, true, 2},
		{"parent", "", []string{"shop.example.test"}, "example.test", false, []int64{0, 1, 2, 3}, true, 2},
		{"subdomain", "", []string{"example.test"}, "app.example.test", false, []int64{0, 1, 2, 3}, true, 2},
		{"look-alike suffix", "", []string{"example.test"}, "notexample.test", false, []int64{0, 2}, false, 1},
		{"separate watched domains", "", []string{"example.test", "second.test"}, "second.test", false, []int64{0, 1, 2, 3}, false, 2},
		{"ID, same domain", "alpha", nil, "example.test", false, []int64{1, 2, 3}, true, 2},
		{"ID, subdomain", "alpha", nil, "app.example.test", false, []int64{1, 2, 3}, true, 2},
		{"ID, look-alike suffix", "alpha", nil, "notexample.test", false, []int64{2}, false, 1},
		{"ID, registered earlier", "alpha", nil, "app.example.test", true, []int64{0, 2, 3}, true, 2},
		{"ID and domain", "alpha", []string{"example.test"}, "test", false, []int64{1, 2, 3}, true, 2},
		{"ID and domain, registered earlier", "alpha", []string{"example.test"}, "app.example.test", true, []int64{0, 1, 2, 3}, true, 2},
		{"ID with another domain", "alpha", []string{"second.test"}, "unrelated.test", false, []int64{0, 2}, true, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			log := &memLog{} // The store refuses a second organisation for a domain.
			private, public := logKeys(t)
			steps := []func(store.Writer) error{registerDomains("alpha", "example.test"), registerDomains("other", test.other)}
			if test.otherFirst {
				slices.Reverse(steps)
			}
			for _, step := range append(steps, addTestKey("alpha"), addTestKey("other")) {
				publish(t, log, private, baseTime, step)
			}
			server := httptest.NewServer(publicLog(func() *memLog { return log }, public, nil))
			defer server.Close()
			var got []int64
			m := openMonitor(t, Config{Server: server.URL, OrgID: test.orgID, Domains: test.domains, LogPublicKey: public,
				StatePath: filepath.Join(t.TempDir(), "state.json")}, func(_ context.Context, event Event) error {
				got = append(got, event.Index)
				return nil
			})
			for range 2 {
				if err := m.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(got, test.want) || m.Flagged() != test.conflict || !m.Found() || len(m.state.Orgs) != test.organisations {
				t.Fatalf("events %v, conflict %t, state %+v", got, m.Flagged(), m.state)
			}
		})
	}
}

func TestMonitorRepeatsFailedRegistrationDelivery(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	publish(t, log, private, baseTime, registerDomains("alpha", "example.test"))
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	attempts := 0
	m := openMonitor(t, Config{Server: server.URL, Domains: []string{"example.test"}, LogPublicKey: public,
		StatePath: filepath.Join(t.TempDir(), "state.json")}, func(context.Context, Event) error {
		attempts++
		if attempts == 1 {
			return ErrDelivery
		}
		return nil
	})
	if err := m.Poll(t.Context()); !errors.Is(err, ErrDelivery) {
		t.Fatal(err)
	}
	if err := m.Poll(t.Context()); err != nil || attempts != 2 {
		t.Fatalf("registration was not delivered again: %d %v", attempts, err)
	}
}

func TestMonitorConvertsVersion1State(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	for _, step := range []func(store.Writer) error{registerDomains("alpha", "example.test"),
		registerDomains("other", "app.example.test"), addTestKey("alpha")} {
		publish(t, log, private, baseTime, step)
	}
	var checkpoint string
	if err := log.View(t.Context(), func(r store.Reader) error {
		cp, err := r.LatestCheckpoint()
		checkpoint = string(cp.Signed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	for _, test := range []struct {
		selector string
		config   Config
		orgID    string
		want     []int64
	}{
		{"org:alpha", Config{OrgID: "alpha"}, "alpha", []int64{1}},
		{"domain:example.test", Config{Domains: []string{"example.test"}}, "alpha", []int64{0, 1}},
		// Version 1 matched no organisation here, so it delivered no key event.
		{"domain:shop.example.test", Config{Domains: []string{"shop.example.test"}}, "", []int64{0, 2}},
	} {
		t.Run(test.selector, func(t *testing.T) {
			cfg := test.config
			cfg.Server, cfg.LogPublicKey, cfg.StatePath = server.URL, public, filepath.Join(t.TempDir(), "state.json")
			old := map[string]any{"v": 1, "selector": test.selector, "checkpoint": checkpoint, "cursor": 3}
			if test.orgID != "" {
				old["org_id"] = test.orgID
			}
			raw, err := canon.Marshal(old)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.StatePath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			var got []int64
			m := openMonitor(t, cfg, func(_ context.Context, event Event) error {
				got = append(got, event.Index)
				return nil
			})
			if m.state.Checkpoint != checkpoint {
				t.Fatal("the saved checkpoint was dropped")
			}
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			// A key event of an organisation that version 1 followed is not repeated.
			if !slices.Equal(got, test.want) || m.state.Version != stateVersion || m.state.Cursor != 3 {
				t.Fatalf("events %v, state %+v", got, m.state)
			}
			closeMonitor(t, m)
			m = openMonitor(t, cfg, func(context.Context, Event) error { return errors.New("unexpected event") })
			if err := m.Poll(t.Context()); err != nil {
				t.Fatalf("converted state did not resume: %v", err)
			}
		})
	}
}

func TestMonitorSeparatesUnusableAnswersFromInconsistency(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	addInitialLog(t, log, private)
	for _, test := range []struct {
		name, path, want string
		answer           http.HandlerFunc
	}{
		{"not found", "/v1/log/checkpoints/latest", "HTTP 404", http.NotFound},
		{"redirect", "/v1/log/checkpoints/latest", "HTTP 307", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example.test/", http.StatusTemporaryRedirect)
		}},
		{"web page", "/v1/log/entries/0", "HTTP 200", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "<html></html>")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public,
				func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != test.path {
						return false
					}
					test.answer(w, r)
					return true
				}))
			defer server.Close()
			m := openMonitor(t, Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")},
				func(context.Context, Event) error { return nil })
			err := m.Poll(t.Context())
			if !errors.Is(err, ErrCheck) || errors.Is(err, ErrInconsistent) || errors.Is(err, ErrUnavailable) ||
				!strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), test.path) {
				t.Fatalf("wrong error: %v", err)
			}
		})
	}
}

func TestMonitorReadsLargestRegistration(t *testing.T) {
	log, _ := openTestLog(t)
	private, public := logKeys(t)
	domains := make([]string, grant.MaxTargets)
	for i := range domains {
		// 253 characters, the longest valid name.
		domains[i] = strings.Join([]string{fmt.Sprintf("a%03d", i) + strings.Repeat("a", 59), strings.Repeat("b", 63),
			strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	}
	org := strings.Repeat("o", 128)
	publish(t, log, private, baseTime, registerDomains(org, domains...))
	server := httptest.NewServer(publicLog(func() *store.SQLite { return log }, public, nil))
	defer server.Close()
	cfg := Config{Server: server.URL, OrgID: org, LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")}
	for range 2 { // The state that holds these domains must load again.
		m := openMonitor(t, cfg, func(context.Context, Event) error { return errors.New("unexpected event") })
		if err := m.Poll(t.Context()); err != nil {
			t.Fatalf("monitor rejected a valid registration: %v", err)
		}
		if len(m.state.Domains) != len(domains) {
			t.Fatal("domains were not taken from the registration")
		}
		closeMonitor(t, m)
	}
}

// An operator who rewrote history can refuse the proof instead of sending a
// wrong one. The signed checkpoint that nothing links to the saved one is still
// reported as inconsistent once that repeats, and the next run is not blocked.
func TestMonitorReportsWithheldConsistencyProof(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"refused":   http.NotFound,
		"malformed": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") },
	} {
		t.Run(name, func(t *testing.T) {
			honest, _ := openTestLog(t)
			forged, _ := openTestLog(t)
			private, public := logKeys(t)
			for log, orgs := range map[*store.SQLite][]string{honest: {"alpha", "beta"}, forged: {"alpha", "evil", "third"}} {
				publish(t, log, private, baseTime, func(w store.Writer) error {
					for _, org := range orgs {
						if err := register(w, org); err != nil {
							return err
						}
					}
					return nil
				})
			}
			var active atomic.Pointer[store.SQLite]
			active.Store(honest)
			server := httptest.NewServer(publicLog(active.Load, public, func(w http.ResponseWriter, r *http.Request) bool {
				if active.Load() != forged || r.URL.Path != "/v1/log/proofs/consistency" {
					return false
				}
				answer(w, r)
				return true
			}))
			defer server.Close()
			cfg := Config{Server: server.URL, OrgID: "alpha", LogPublicKey: public, StatePath: filepath.Join(t.TempDir(), "state.json")}
			m := openMonitor(t, cfg, func(context.Context, Event) error { return nil })
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			active.Store(forged)
			for range stalledPasses - 1 {
				if err := m.Poll(t.Context()); !errors.Is(err, ErrCheck) || errors.Is(err, ErrInconsistent) {
					t.Fatalf("wrong error before the refusal is established: %v", err)
				}
			}
			err := m.Poll(t.Context())
			if !errors.Is(err, ErrInconsistent) || !strings.Contains(err.Error(), "scopex") {
				t.Fatalf("a withheld proof is not reported as inconsistent: %v", err)
			}
			if _, err := os.Lstat(cfg.StatePath + conflictSuffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a withheld proof left a conflict file: %v", err)
			}
			active.Store(honest)
			if err := m.Poll(t.Context()); err != nil {
				t.Fatalf("the next run is blocked: %v", err)
			}
		})
	}
}
