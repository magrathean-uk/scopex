package monitor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json/jsontext"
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
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// memLog is a log whose operator keeps to none of the store's rules.
type memLog struct {
	store.Writer // Nil. The tests use only the methods below.
	leaves       [][]byte
	hashes       []tlog.Hash
	checkpoint   store.Checkpoint
}

func (l *memLog) View(_ context.Context, read func(store.Reader) error) error     { return read(l) }
func (l *memLog) Update(_ context.Context, change func(store.Writer) error) error { return change(l) }
func (l *memLog) LeafCount() (int64, error)                                       { return int64(len(l.leaves)), nil }
func (l *memLog) LatestCheckpoint() (store.Checkpoint, error)                     { return l.checkpoint, nil }
func (l *memLog) RegisterOrg(entry tlog.Entry, _ []byte) (int64, error)           { return tlog.Append(l, entry) }
func (l *memLog) AddKey(entry tlog.Entry) (int64, error)                          { return tlog.Append(l, entry) }

func (l *memLog) Leaf(index int64) ([]byte, error) {
	if index < 0 || index >= int64(len(l.leaves)) {
		return nil, store.ErrNotFound
	}
	return l.leaves[index], nil
}

func (l *memLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	hashes := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		hashes[i] = l.hashes[index]
	}
	return hashes, nil
}

func (l *memLog) AppendLeaf(_ int64, leaf []byte, hashes []tlog.Hash) error {
	l.leaves, l.hashes = append(l.leaves, leaf), append(l.hashes, hashes...)
	return nil
}

func (l *memLog) SaveCheckpoint(signed []byte, extras tlog.Extras) error {
	head, err := tlog.ReadCheckpoint(signed)
	l.checkpoint = store.Checkpoint{Head: head, Signed: signed, Extras: extras}
	return err
}

func appendEntries(entries ...tlog.Entry) func(store.Writer) error {
	return func(w store.Writer) error {
		for _, entry := range entries {
			if _, err := tlog.Append(w.(*memLog), entry); err != nil {
				return err
			}
		}
		return nil
	}
}

func registerMany(prefix string, count int) func(store.Writer) error {
	return func(w store.Writer) error {
		for i := range count {
			name := fmt.Sprintf("%s%d", prefix, i)
			if err := registerDomains(name, name+".example.test")(w); err != nil {
				return err
			}
		}
		return nil
	}
}

func serve(t *testing.T, log *memLog, public string, alter func(http.ResponseWriter, *http.Request) bool) string {
	t.Helper()
	server := httptest.NewServer(publicLog(func() *memLog { return log }, public, alter))
	t.Cleanup(server.Close)
	return server.URL
}

// leafRanges adds the route for leaf ranges, with at most limit leaves an answer.
func leafRanges(log *memLog, limit int, change func([]jsontext.Value)) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/log/entries" {
			return false
		}
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		asked, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var entries []jsontext.Value
		for _, leaf := range log.leaves[from:min(from+asked, from+limit, len(log.leaves))] {
			entries = append(entries, leaf)
		}
		if change != nil {
			change(entries)
		}
		raw, err := canon.Marshal(map[string]any{"entries": entries, "from": from, "tree_size": len(log.leaves)})
		if err != nil {
			http.Error(w, "test", http.StatusInternalServerError)
			return true
		}
		w.Write(raw)
		return true
	}
}

func TestMonitorReadsLeafRanges(t *testing.T) {
	private, public := logKeys(t)
	for _, limit := range []int{1, 3, 7, 256} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			log := &memLog{}
			requests := 0
			ranges := leafRanges(log, limit, nil)
			cfg := Config{LogPublicKey: public, Domains: []string{"example.test"}, StatePath: filepath.Join(t.TempDir(), "state.json"),
				Server: serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
					requests++
					if strings.HasPrefix(r.URL.Path, "/v1/log/entries/") {
						t.Error("asked for a single leaf")
					}
					return ranges(w, r)
				})}
			var got []int64
			emit := func(_ context.Context, event Event) error {
				got = append(got, event.Index)
				return nil
			}
			var m *Monitor
			size := 0
			for i, add := range []int{1, 4, 13, 1, 45, 2} {
				publish(t, log, private, baseTime, registerMany(fmt.Sprintf("org%d-", i), add))
				size += add
				if i%2 == 0 { // Every other round starts from the state file alone.
					if m != nil {
						closeMonitor(t, m)
					}
					m = openMonitor(t, cfg, emit)
				}
				requests = 0
				if err := m.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if most := 3 + 2*(add/limit+1); requests > most {
					t.Fatalf("%d requests for %d leaves", requests, add)
				}
			}
			for i, index := range got {
				if index != int64(i) {
					t.Fatalf("wrong order: %v", got)
				}
			}
			if len(got) != size {
				t.Fatalf("%d events for %d leaves", len(got), size)
			}
		})
	}
}

// Cancelling between two leaves of one range ends the check there. The next one
// goes on behind the last delivered leaf and ends like one that never stopped.
func TestMonitorStopsWithinLeafRange(t *testing.T) {
	const size, stop = 20, 10
	private, public := logKeys(t)
	log := &memLog{}
	publish(t, log, private, baseTime, registerMany("org", size))
	for _, limit := range []int{7, 256} { // Stops in the second of three ranges, or in the only one.
		for _, reopen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d, reopen %t", limit, reopen), func(t *testing.T) {
				requests := 0
				ranges := leafRanges(log, limit, nil)
				server := serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
					requests++
					return ranges(w, r)
				})
				config := func() Config {
					return Config{LogPublicKey: public, Domains: []string{"example.test"}, Server: server,
						StatePath: filepath.Join(t.TempDir(), "state.json")}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var got []int64
				asked := 0
				emit := func(_ context.Context, event Event) error {
					got = append(got, event.Index)
					if len(got) == stop {
						asked = requests
						cancel()
					}
					return nil
				}
				cfg := config()
				m := openMonitor(t, cfg, emit)
				if err := m.Poll(ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v", err)
				}
				if len(got) != stop || requests != asked {
					t.Fatalf("delivered %d leaves, want %d; %d requests after the cancellation", len(got), stop, requests-asked)
				}
				if m.state.Cursor != stop || m.persisted.Cursor != stop || m.lastPass != nil {
					t.Fatalf("cursor %d, saved %d, last pass %v", m.state.Cursor, m.persisted.Cursor, m.lastPass)
				}
				if reopen {
					closeMonitor(t, m)
					m = openMonitor(t, cfg, emit)
				}
				if err := m.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}

				var want []int64
				whole := config()
				if err := openMonitor(t, whole, func(_ context.Context, event Event) error {
					want = append(want, event.Index)
					return nil
				}).Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if len(want) != size || !slices.Equal(got, want) {
					t.Fatalf("delivered %v, without a stop %v", got, want)
				}
				resumed, err := os.ReadFile(cfg.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				if uninterrupted, err := os.ReadFile(whole.StatePath); err != nil || !bytes.Equal(resumed, uninterrupted) {
					t.Fatalf("state %s, without a stop %s, %v", resumed, uninterrupted, err)
				}
			})
		}
	}
}

func TestMonitorAuthenticatesLeafRanges(t *testing.T) {
	private, public := logKeys(t)
	for _, limit := range []int{7, 256} { // With and without an inclusion proof for the last leaf.
		for name, change := range map[string]func([]jsontext.Value){
			"replaced leaf": func(entries []jsontext.Value) {
				entries[2] = slices.Clone(entries[2])
				copy(entries[2][strings.Index(string(entries[2]), "example"):], "exbmple")
			},
			"swapped leaves": func(entries []jsontext.Value) { entries[1], entries[2] = entries[2], entries[1] },
		} {
			t.Run(fmt.Sprintf("%s, %d", name, limit), func(t *testing.T) {
				log := &memLog{}
				publish(t, log, private, baseTime, registerMany("org", 20))
				m := openMonitor(t, Config{LogPublicKey: public, Domains: []string{"test"}, StatePath: filepath.Join(t.TempDir(), "state.json"),
					Server: serve(t, log, public, leafRanges(log, limit, change))},
					func(context.Context, Event) error { return errors.New("delivered an unproved leaf") })
				if err := m.Poll(t.Context()); !errors.Is(err, ErrInconsistent) {
					t.Fatalf("accepted altered leaves: %v", err)
				}
			})
		}
	}
}

func refuse(w http.ResponseWriter) bool {
	w.WriteHeader(http.StatusServiceUnavailable)
	return true
}

func TestMonitorReportsWithheldEvidence(t *testing.T) {
	private, public := logKeys(t)
	for _, test := range []struct{ path, query, want string }{
		{"/v1/log/entries/2", "", "leaf 2 of 4"},
		{"/v1/log/proofs/inclusion", "index=2&size=4", "inclusion proof of leaf 2 at size 4"},
		{"/v1/log/proofs/consistency", "from=1&to=4", "consistency proof from size 1 to 4"},
	} {
		t.Run(test.path, func(t *testing.T) {
			log := &memLog{}
			publish(t, log, private, baseTime, registerMany("first", 1))
			hiding := false
			m := openMonitor(t, Config{LogPublicKey: public, OrgID: "first0", StatePath: filepath.Join(t.TempDir(), "state.json"),
				Server: serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
					return hiding && r.URL.Path == test.path && r.URL.RawQuery == test.query && refuse(w)
				})}, func(context.Context, Event) error { return nil })
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			publish(t, log, private, baseTime, registerMany("more", 3))
			hiding = true
			err := m.Poll(t.Context())
			if !errors.Is(err, ErrWithheld) || errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), test.want) ||
				!strings.Contains(err.Error(), "last complete check: size 1") {
				t.Fatalf("withheld evidence is not reported: %v", err)
			}
			hiding = false
			if err := m.Poll(t.Context()); err != nil || m.state.Stalled != 0 {
				t.Fatalf("did not recover: %v", err)
			}
		})
	}
}

// A server that also fails right after the refused leaf, or answers 404 for it
// as a proxy does, looks like an outage, but not when each new check ends at the
// same leaf.
func TestMonitorCountsChecksThatEndAtTheSameLeaf(t *testing.T) {
	private, public := logKeys(t)
	for status, early := range map[int]error{http.StatusServiceUnavailable: ErrUnavailable, http.StatusNotFound: ErrCheck} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			log := &memLog{}
			publish(t, log, private, baseTime, registerMany("org", 3))
			refused := false
			cfg := Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
				Server: serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == "/v1/log/entries/2" {
						refused = true
					}
					if refused {
						w.WriteHeader(status)
					}
					return refused
				})}
			for i := 1; i <= stalledPasses; i++ {
				refused = false
				m := openMonitor(t, cfg, func(context.Context, Event) error { return nil })
				err := m.Once(t.Context())
				if want := i == stalledPasses; errors.Is(err, ErrWithheld) != want || errors.Is(err, early) == want {
					t.Fatalf("check %d: %v", i, err)
				}
				closeMonitor(t, m)
			}
		})
	}
}

var errStop = errors.New("the test ends the run")

// stopAfter lets the waits of a monitor pass until its clock has moved on by d.
func stopAfter(m *Monitor, d time.Duration) {
	begin, pass := m.now(), m.wait
	m.wait = func(ctx context.Context, delay time.Duration) error {
		if m.now().Sub(begin) >= d {
			return errStop
		}
		return pass(ctx, delay)
	}
}

func TestMonitorSurvivesShortOutages(t *testing.T) {
	private, public := logKeys(t)
	const proof = "/v1/log/proofs/consistency"
	for _, test := range []struct {
		name, path string
		status     int
		requests   int // How many of them fail.
	}{
		{"proxy answers for the checkpoint", "/" + latestPath, http.StatusNotFound, 1},
		{"proxy answers for the proof", proof, http.StatusNotFound, 1},
		{"back for the control request", proof, http.StatusServiceUnavailable, maxAttempts},
	} {
		t.Run(test.name, func(t *testing.T) {
			log := &memLog{}
			publish(t, log, private, baseTime, registerMany("org", 2))
			failures := 0
			var alarms []Alarm
			m := openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
				Alarm: func(_ context.Context, alarm Alarm) error { alarms = append(alarms, alarm); return nil },
				Server: serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
					if failures == 0 || r.URL.Path != test.path {
						return false
					}
					failures--
					w.WriteHeader(test.status)
					return true
				})}, func(context.Context, Event) error { return nil })
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			publish(t, log, private, baseTime, registerMany("more", 1))
			failures = test.requests
			stopAfter(m, 5*time.Minute)
			if err := m.Follow(t.Context(), time.Minute, nil); !errors.Is(err, errStop) || len(alarms) != 0 {
				t.Fatalf("a short outage gives alarms %v and ends the monitor: %v", alarms, err)
			}
			if failures != 0 || m.lastPass.Size != 3 {
				t.Fatalf("did not recover: size %d", m.lastPass.Size)
			}
		})
	}
}

// A server can answer often enough that no request fails for good and still
// never let a check end.
func TestMonitorRaisesAlarmsDuringLongCheck(t *testing.T) {
	private, public := logKeys(t)
	log := &memLog{}
	publish(t, log, private, baseTime, registerMany("org", 60))
	ranges := leafRanges(log, 1, nil)
	requests := 0
	alarms := make(map[string]time.Time)
	m := openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
		Witnesses: cosign.Policy{Keys: []string{testWitness(t).VerifierKey()}},
		Alarm: func(_ context.Context, alarm Alarm) error {
			if _, repeated := alarms[alarm.Alarm]; repeated {
				t.Errorf("alarm %s was sent again", alarm.Alarm)
			}
			alarms[alarm.Alarm] = alarm.Time
			return nil
		},
		Server: serve(t, log, public, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/v1/log/entries" {
				return false
			}
			if requests++; requests%maxAttempts != 0 {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
				return true
			}
			return ranges(w, r)
		})}, func(context.Context, Event) error { return nil })
	begin := m.now()
	stopAfter(m, 3*time.Hour)
	if err := m.Follow(t.Context(), time.Minute, nil); err == nil || m.lastPass != nil {
		t.Fatalf("a check was completed: %v", err)
	}
	for name, limit := range map[string]time.Duration{
		"log_unavailable":        silentFor + maxRetryAfter,
		"witness_quorum_missing": DefaultWitnessGrace + maxAttempts*maxRetryAfter,
	} {
		if at, ok := alarms[name]; !ok || at.Sub(begin) > limit {
			t.Errorf("alarm %s is missing or late: %v", name, alarms)
		}
	}
}

// The webhook is down when the alarm is raised, and the cause persists.
func TestMonitorDeliversAlarmAfterWebhookOutage(t *testing.T) {
	private, public := logKeys(t)
	for want, answer := range map[string]func(http.ResponseWriter) bool{
		"witness_quorum_missing": nil,
		"log_unavailable":        refuse,
		"check_failed":           func(w http.ResponseWriter) bool { w.WriteHeader(http.StatusNotFound); return true },
	} {
		t.Run(want, func(t *testing.T) {
			log := &memLog{}
			publish(t, log, private, baseTime, registerMany("org", 2))
			var m *Monitor
			var first time.Time
			var delivered []Alarm
			down := false
			m = openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
				Witnesses: cosign.Policy{Keys: []string{testWitness(t).VerifierKey()}},
				Alarm: func(_ context.Context, alarm Alarm) error {
					if first.IsZero() {
						first = m.now()
					}
					if m.now().Sub(first) < 10*time.Minute {
						return ErrDelivery
					}
					delivered = append(delivered, alarm)
					return nil
				},
				Server: serve(t, log, public, func(w http.ResponseWriter, _ *http.Request) bool { return down && answer(w) }),
			}, func(context.Context, Event) error { return nil })
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			down = answer != nil
			stopAfter(m, 2*time.Hour)
			if err := m.Follow(t.Context(), time.Minute, nil); !errors.Is(err, errStop) {
				t.Fatal(err)
			}
			if len(delivered) != 1 || delivered[0].Alarm != want || !delivered[0].Time.Equal(first) {
				t.Fatalf("delivered %v, first raised at %s", delivered, first)
			}
		})
	}
}

// The last alarm of a run outlasts a short outage of the webhook too.
func TestMonitorDeliversAlarmBeforeItEnds(t *testing.T) {
	private, public := logKeys(t)
	log := &memLog{}
	publish(t, log, private, baseTime, registerMany("org", 2))
	var m *Monitor
	begin, delivered := time.Time{}, 0
	m = openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", Server: serve(t, log, public, nil),
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		Alarm: func(context.Context, Alarm) error {
			if m.now().Sub(begin) < time.Minute {
				return ErrDelivery
			}
			delivered++
			return nil
		}}, func(context.Context, Event) error { return nil })
	if err := m.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	*log = memLog{}
	publish(t, log, private, baseTime, registerMany("rewritten", 2))
	begin = m.now()
	if err := m.Follow(t.Context(), time.Minute, nil); !errors.Is(err, ErrInconsistent) || delivered != 1 {
		t.Fatalf("%d alarms delivered: %v", delivered, err)
	}
}

func TestMonitorContinuesAfterRateLimit(t *testing.T) {
	private, public := logKeys(t)
	log := &memLog{}
	publish(t, log, private, baseTime, registerMany("org", 40))
	allowance, limited := 10, 0
	var lines []string
	m := openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
		Notify: func(line string) { lines = append(lines, line) },
		Server: serve(t, log, public, func(w http.ResponseWriter, _ *http.Request) bool {
			if allowance == 0 {
				limited++
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusTooManyRequests)
				return true
			}
			allowance--
			return false
		})}, func(context.Context, Event) error { return nil })
	pass := m.wait
	m.wait = func(ctx context.Context, delay time.Duration) error {
		if delay != 7*time.Second {
			t.Errorf("waited %s instead of the time the server gave", delay)
		}
		allowance = 10
		return pass(ctx, delay)
	}
	if err := m.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	if limited == 0 || m.state.Cursor != 40 || !slices.ContainsFunc(lines, func(line string) bool {
		return strings.Contains(line, " of 40 leaves") && strings.Contains(line, "7s")
	}) {
		t.Fatalf("limited %d times, cursor %d: %q", limited, m.state.Cursor, lines)
	}
}

func testWitness(t *testing.T) *cosign.Signer {
	t.Helper()
	signer, err := cosign.NewSigner("witness.example/test", "ed25519", make([]byte, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func cosignLatest(t *testing.T, log *memLog, witness *cosign.Signer) {
	t.Helper()
	cp, err := cosign.ParseCheckpoint(log.checkpoint.Signed)
	if err != nil {
		t.Fatal(err)
	}
	line, err := witness.Sign(cp, baseTime)
	if err != nil {
		t.Fatal(err)
	}
	log.checkpoint.Extras.Cosignatures = [][]byte{[]byte(line)}
}

func TestMonitorRequiresWitnessQuorum(t *testing.T) {
	private, public := logKeys(t)
	witness := testWitness(t)
	for _, test := range []struct {
		name   string
		signed bool // The witness cosigns while the monitor waits.
	}{{"late cosignature", true}, {"fork without cosignature", false}} {
		t.Run(test.name, func(t *testing.T) {
			log := &memLog{}
			publish(t, log, private, baseTime, registerMany("org", 2))
			cosignLatest(t, log, witness)
			var alarms []Alarm
			m := openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", StatePath: filepath.Join(t.TempDir(), "state.json"),
				Server: serve(t, log, public, nil), Witnesses: cosign.Policy{Keys: []string{witness.VerifierKey()}},
				Alarm: func(_ context.Context, alarm Alarm) error { alarms = append(alarms, alarm); return nil },
			}, func(context.Context, Event) error { return nil })
			if err := m.Once(t.Context()); err != nil || m.witnessedSize != 2 {
				t.Fatalf("a cosigned checkpoint was refused: %v", err)
			}
			// The log signs and proves this checkpoint, so only the witness can tell.
			publish(t, log, private, baseTime, registerMany("rogue", 1))
			waited := 0
			pass := m.wait
			m.wait = func(ctx context.Context, delay time.Duration) error {
				if waited++; waited == 2 && test.signed {
					cosignLatest(t, log, witness)
				}
				return pass(ctx, delay)
			}
			err := m.Once(t.Context())
			if test.signed {
				if err != nil || waited != 2 || m.witnessedSize != 3 || len(alarms) != 0 {
					t.Fatalf("waited %d times: %v", waited, err)
				}
				return
			}
			if !errors.Is(err, ErrUnwitnessed) || !strings.Contains(err.Error(), "size 3") || len(alarms) != 1 ||
				alarms[0].Alarm != "witness_quorum_missing" {
				t.Fatalf("no alarm for a checkpoint without its quorum: %v %v", err, alarms)
			}
		})
	}
}

// signedRevocation returns a revocation entry as a holder of key would sign it.
func signedRevocation(t *testing.T, digest canon.Digest, keyID string, key ed25519.PrivateKey) tlog.Entry {
	t.Helper()
	intent, err := tlog.RevocationDigest("alpha", digest, baseTime)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := sig.Sign(keyID, key, sig.PurposeRevocation, intent)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Entry{Type: tlog.GrantRevoke, OrgID: "alpha", GrantDigest: digest, RevokedAt: baseTime, RevocationSignature: &envelope}
}

func TestMonitorFlagsGrantEntriesWithoutSigners(t *testing.T) {
	private, public := logKeys(t)
	seed := sha256.Sum256([]byte("genuine signer"))
	key := ed25519.NewKeyFromSeed(seed[:])
	forger := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	digest := canon.Sum([]byte("grant"))
	issue := tlog.Entry{Type: tlog.GrantIssue, OrgID: "alpha", GrantDigest: digest, SignerKeyIDs: []string{"signer"}, IssuedAt: baseTime}
	passkey := signedRevocation(t, digest, "passkey", key)
	passkey.RevocationSignature = &sig.Envelope{KeyID: "passkey", Alg: sig.WebAuthn, Signature: make([]byte, 64),
		AuthenticatorData: make([]byte, 37), ClientDataJSON: []byte("{}")}
	// A COSE_Key for Ed25519.
	cose := append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, key.Public().(ed25519.PublicKey)...)
	log := &memLog{}
	publish(t, log, private, baseTime, registerDomains("alpha", "alpha.example.test"))
	publish(t, log, private, baseTime, appendEntries(
		tlog.Entry{Type: tlog.KeyAdd, OrgID: "alpha", KeyID: "signer", PublicKey: key.Public().(ed25519.PublicKey),
			Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: baseTime},
		issue,
		signedRevocation(t, digest, "signer", key),
		signedRevocation(t, digest, "signer", forger),
		signedRevocation(t, digest, "stranger", key),
		issue,
		passkey,
		tlog.Entry{Type: tlog.KeyAdd, OrgID: "alpha", KeyID: "passkey", PublicKey: cose,
			Alg: sig.WebAuthn, Assurance: tlog.IDPAdmin, AddedAt: baseTime},
		passkey,
	))
	flagged := []string{"4 revocation_signature_invalid", "5 revocation_key_unknown", "6 grant_issued_again", "7 revocation_key_unknown"}
	all := append(append([]string{"1", "2", "3"}, flagged...), "8")

	run := func(t *testing.T, cfg Config) (*Monitor, []string) {
		var got []string
		m := openMonitor(t, cfg, func(_ context.Context, event Event) error {
			line := strconv.FormatInt(event.Index, 10)
			for _, problem := range event.Problems {
				line += " " + string(problem)
			}
			if event.SignatureUnchecked {
				line += " unchecked"
			}
			got = append(got, line)
			return nil
		})
		if err := m.Once(t.Context()); err != nil || !m.Flagged() {
			t.Fatalf("flagged %t: %v", m.Flagged(), err)
		}
		return m, got
	}
	cfg := Config{LogPublicKey: public, OrgID: "alpha", Server: serve(t, log, public, nil), StatePath: filepath.Join(t.TempDir(), "state.json")}
	m, got := run(t, cfg)
	if want := append(slices.Clone(all), "9 unchecked"); !slices.Equal(got, want) {
		t.Fatalf("events %q, want %q", got, want)
	}
	closeMonitor(t, m)
	checked := cfg
	checked.StatePath = filepath.Join(t.TempDir(), "state.json")
	checked.WebAuthn = sig.WebAuthnPolicy{RPID: "example.test", Origins: []string{"https://example.test"}}
	_, got = run(t, checked)
	if want := append(slices.Clone(all), "9 revocation_signature_invalid"); !slices.Equal(got, want) {
		t.Fatalf("with a relying party: events %q, want %q", got, want)
	}

	// A state of version 2 has none of this: only the problems are delivered.
	old := m.state
	raw, err := canon.Marshal(map[string]any{"v": 2, "selector": old.Selector, "checkpoint": old.Checkpoint, "cursor": old.Cursor,
		"org_id": old.OrgID, "domains": old.Domains, "organisations": old.Orgs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.StatePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m, got = run(t, cfg)
	if !slices.Equal(got, flagged) || m.state.Cursor != old.Cursor || m.state.Rechecked != 0 || len(m.state.Keys) != 2 {
		t.Fatalf("after conversion: events %q, state %+v", got, m.state)
	}
}

// An organisation under a related domain enrols keys without end. Only its own
// keys are dropped, and the state can still be saved.
func TestMonitorLimitsKeysOfRelatedOrganisation(t *testing.T) {
	private, public := logKeys(t)
	seed := sha256.Sum256([]byte("genuine signer"))
	key := ed25519.NewKeyFromSeed(seed[:])
	keyAdd := func(org, id string) tlog.Entry {
		return tlog.Entry{Type: tlog.KeyAdd, OrgID: org, KeyID: id, PublicKey: key.Public().(ed25519.PublicKey),
			Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: baseTime}
	}
	for name, cfg := range map[string]Config{
		"by ID":     {OrgID: "alpha"},
		"by domain": {Domains: []string{"example.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			log := &memLog{}
			tenant := strings.Repeat("t", 128)
			publish(t, log, private, baseTime, registerDomains(tenant, "tenant.example.test"))
			publish(t, log, private, baseTime, registerDomains("alpha", "example.test"))
			publish(t, log, private, baseTime, appendEntries(keyAdd("alpha", "signer")))
			var last Event
			var lines []string
			cfg.LogPublicKey, cfg.StatePath = public, filepath.Join(t.TempDir(), "state.json")
			cfg.Server = serve(t, log, public, leafRanges(log, maxRange, nil))
			cfg.Notify = func(line string) { lines = append(lines, line) }
			emit := func(_ context.Context, event Event) error { last = event; return nil }
			m := openMonitor(t, cfg, emit)
			if err := m.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			for i := range maxKeys + 10 { // Not through the log, which would save the state for each.
				m.record(keyAdd(tenant, fmt.Sprintf("%0128d", i)))
			}
			digest := canon.Sum([]byte("grant"))
			unknown := signedRevocation(t, digest, "stranger", key)
			unknown.OrgID = tenant
			for _, test := range []struct {
				entry     tlog.Entry
				problems  []Problem
				unchecked bool
			}{
				{signedRevocation(t, digest, "signer", key), nil, false},
				{signedRevocation(t, digest, "stranger", key), []Problem{RevocationKeyUnknown}, false},
				{unknown, nil, true},
			} {
				publish(t, log, private, baseTime, appendEntries(test.entry))
				if err := m.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				if last.Index != int64(len(log.leaves)-1) || !slices.Equal(last.Problems, test.problems) || last.SignatureUnchecked != test.unchecked {
					t.Fatalf("wrong event: %+v", last)
				}
			}
			if !strings.Contains(lines[len(lines)-1], "more keys than the monitor keeps") {
				t.Fatalf("the reason is missing: %q", lines)
			}
			closeMonitor(t, m)
			m = openMonitor(t, cfg, emit)
			if len(m.state.Keys) != maxKeys || !slices.ContainsFunc(m.state.Orgs, func(org registration) bool { return org.KeysDropped }) {
				t.Fatalf("%d keys saved, organisations %+v", len(m.state.Keys), m.state.Orgs)
			}
		})
	}
}

func TestMonitorNamesFirstCoveringCheckpoint(t *testing.T) {
	private, public := logKeys(t)
	log := &memLog{}
	publish(t, log, private, baseTime, registerDomains("alpha", "example.test"))
	at := baseTime.Add(10 * 24 * time.Hour)
	publish(t, log, private, at, addTestKey("alpha"))
	failed := false
	var got Event
	m := openMonitor(t, Config{LogPublicKey: public, OrgID: "alpha", Server: serve(t, log, public, nil),
		StatePath: filepath.Join(t.TempDir(), "state.json")}, func(_ context.Context, event Event) error {
		if !failed {
			failed = true
			return ErrDelivery
		}
		if event.Index == 1 {
			got = event
		}
		return nil
	})
	if err := m.Poll(t.Context()); !errors.Is(err, ErrDelivery) {
		t.Fatal(err)
	}
	publish(t, log, private, at.Add(time.Hour), registerMany("other", 1))
	if err := m.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got.Index != 1 || !got.Entry.AddedAt.Equal(baseTime) || got.CoveredBy.Size != 2 || !got.CoveredBy.Time.Equal(at) {
		t.Fatalf("wrong times: %+v", got)
	}
}

// A selector without a registration keeps earlier heads only if a later leaf can
// make the monitor read the earlier leaves again.
func TestMonitorKeepsOnlyHeadsItCanNeed(t *testing.T) {
	const checks = 40
	for _, tc := range []struct {
		name    string
		orgID   string
		domains []string
		kept    int
		covered []int64 // The covering size of each delivered event.
	}{
		{"domain", "", []string{"alpha.test"}, 1, []int64{checks + 1}},
		{"organisation and domain", "alpha", []string{"alpha.test"}, 1, nil},
		{"organisation", "alpha", nil, checks, []int64{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			private, public := logKeys(t)
			log := &memLog{}
			var events []Event
			m := openMonitor(t, Config{LogPublicKey: public, OrgID: tc.orgID, Domains: tc.domains, Server: serve(t, log, public, nil),
				StatePath: filepath.Join(t.TempDir(), "state.json")}, func(_ context.Context, event Event) error {
				events = append(events, event)
				return nil
			})
			poll := func(at time.Time, change func(store.Writer) error) {
				t.Helper()
				publish(t, log, private, at, change)
				if err := m.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			peak := 0
			for i := range checks {
				// Leaf 0 relates only to the domain that "alpha" registers last.
				name := fmt.Sprintf("other%d.test", i)
				if i == 0 && tc.domains == nil {
					name = "www.alpha.test"
				}
				poll(baseTime.Add(time.Duration(i)*time.Minute), registerDomains(fmt.Sprintf("other%d", i), name))
				peak = max(peak, len(m.seen))
			}
			if peak != tc.kept || m.Found() || len(events) != 0 {
				t.Fatalf("kept %d heads, want %d; events %+v", peak, tc.kept, events)
			}
			poll(baseTime.Add(checks*time.Minute), registerDomains("alpha", "alpha.test"))
			if !m.Found() || len(m.seen) != 1 {
				t.Fatalf("found %t, %d heads", m.Found(), len(m.seen))
			}
			var covered []int64
			for _, event := range events {
				covered = append(covered, event.CoveredBy.Size)
				if want := baseTime.Add(time.Duration(event.CoveredBy.Size-1) * time.Minute); !event.CoveredBy.Time.Equal(want) {
					t.Errorf("leaf %d is covered at %s, want %s", event.Index, event.CoveredBy.Time, want)
				}
			}
			if !slices.Equal(covered, tc.covered) {
				t.Fatalf("events are covered by %v, want %v", covered, tc.covered)
			}
		})
	}
}

func TestMonitorLocksItsState(t *testing.T) {
	_, public := logKeys(t)
	cfg := Config{LogPublicKey: public, OrgID: "alpha", Server: "https://log.example.test", StatePath: filepath.Join(t.TempDir(), "state.json")}
	emit := func(context.Context, Event) error { return nil }
	first := openMonitor(t, cfg, emit)
	if _, err := Open(cfg, emit); !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), cfg.StatePath) {
		t.Fatalf("a second monitor opened the same state: %v", err)
	}
	closeMonitor(t, first)
	openMonitor(t, cfg, emit)
}

func TestDefaultStateName(t *testing.T) {
	_, public := logKeys(t)
	_, otherLog := logKeys(t)
	base := Config{LogPublicKey: public, Domains: []string{"b.example.test", "a.example.test"}}
	name := func(cfg Config, delivery string) string {
		t.Helper()
		name, err := DefaultStateName(cfg, delivery)
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	want := name(base, "output")
	if name(Config{LogPublicKey: public, Domains: []string{"A.example.test", "b.example.test."}}, "output") != want {
		t.Fatal("the same selector gives another file")
	}
	for what, other := range map[string]string{
		"delivery": name(base, "webhook"),
		"selector": name(Config{LogPublicKey: public, OrgID: "alpha"}, "output"),
		"log":      name(Config{LogPublicKey: otherLog, Domains: base.Domains}, "output"),
	} {
		if other == want {
			t.Errorf("another %s gives the same file", what)
		}
	}
}

func TestWebhookReceivesAlarmsAndHeartbeats(t *testing.T) {
	private, public := logKeys(t)
	var bodies []string
	failures := 0
	hooks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failures > 0 {
			failures--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
	}))
	defer hooks.Close()
	hook, err := Webhook(hooks.URL)
	if err != nil {
		t.Fatal(err)
	}
	log := &memLog{}
	publish(t, log, private, baseTime, registerMany("org", 3))
	m := openMonitor(t, Config{LogPublicKey: public, OrgID: "org0", Server: serve(t, log, public, nil),
		StatePath: filepath.Join(t.TempDir(), "state.json"), Alarm: hook.Alarm, Heartbeat: hook.Heartbeat, HeartbeatEvery: time.Hour}, hook.Event)
	// Follow for three hours, then see a rewritten log.
	polls := 0
	pass := m.wait
	m.wait = func(ctx context.Context, delay time.Duration) error {
		if polls++; polls == 6 {
			*log = memLog{}
			publish(t, log, private, baseTime, registerMany("rewritten", 3))
			failures = 1
		}
		return pass(ctx, delay)
	}
	if err := m.Follow(t.Context(), 30*time.Minute, nil); !errors.Is(err, ErrInconsistent) {
		t.Fatal(err)
	}
	if len(bodies) != 4 {
		t.Fatalf("messages: %q", bodies)
	}
	for _, beat := range bodies[:3] {
		if !strings.Contains(beat, `"kind":"heartbeat"`) || !strings.Contains(beat, `"verified_size":3`) {
			t.Fatalf("no heartbeat: %s", beat)
		}
	}
	for _, want := range []string{`"kind":"alarm"`, `"alarm":"inconsistent_log"`, `"verified_size":3`, "INCONSISTENT LOG"} {
		if !strings.Contains(bodies[3], want) {
			t.Fatalf("the alarm lacks %s: %s", want, bodies[3])
		}
	}
}
