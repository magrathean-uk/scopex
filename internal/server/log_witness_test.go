package server

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/logsign"
)

// Most tests start servers whose witnesses do not answer yet. Those that are about
// the wait set it themselves.
func init() { witnessWait = 0 }

func waitForWitnessesFor(t *testing.T, limit time.Duration) {
	before := witnessWait
	witnessWait = limit
	t.Cleanup(func() { witnessWait = before })
}

// testWitness is a real witness that answers once watch has given it a log.
type testWitness struct {
	config WitnessConfig
	signer *cosign.Signer
	late   *lateHandler
}

func newTestWitness(t *testing.T, name string) testWitness {
	t.Helper()
	seed := make([]byte, 32)
	rand.Read(seed)
	signer, err := cosign.NewSigner(name, "ed25519", seed)
	if err != nil {
		t.Fatal(err)
	}
	late := &lateHandler{}
	server := httptest.NewServer(late)
	t.Cleanup(server.Close)
	return testWitness{WitnessConfig{URL: server.URL, Key: signer.VerifierKey()}, signer, late}
}

func (w testWitness) watch(t *testing.T, f *httpFixture) {
	t.Helper()
	witness, err := anchor.OpenWitness(t.Context(), filepath.Join(t.TempDir(), "witness.sqlite"), w.signer, []string{f.app.signer.VerifierKey()}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { witness.Close() })
	w.answer(witness.Handler())
}

// answer replaces what the witness does, and returns what it did before.
func (w testWitness) answer(h http.Handler) http.Handler {
	w.late.mu.Lock()
	defer w.late.mu.Unlock()
	before := w.late.h
	w.late.h = h
	return before
}

func withWitnesses(quorum int, witnesses ...testWitness) func(*Config) {
	return func(c *Config) {
		c.IPPerMinute = 100000
		c.Anchoring = &AnchoringConfig{WitnessQuorum: quorum, IntervalSeconds: 1}
		for _, w := range witnesses {
			c.Anchoring.Witnesses = append(c.Anchoring.Witnesses, w.config)
		}
	}
}

func (f *httpFixture) cosignatures() int {
	return len(f.evidence(fmt.Sprintf("%d/anchoring", f.head().Size)).Cosignatures)
}

// restoredFolder returns a stopped server whose whole folder is an older copy: the
// log lacks the last entry, which the witness has cosigned. The record beside the
// database went back with it, so only the witness knows that the log was longer.
func restoredFolder(t *testing.T, witness testWitness) (*httpFixture, cookieHeader) {
	t.Helper()
	f := newServer(t, withWitnesses(1, witness), Options{})
	witness.watch(t, f)
	alice := f.login("alice")
	eventually(t, "the first cosignature", func() bool { return f.cosignatures() == 1 })
	f.stop()
	backup, err := os.ReadFile(f.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	f.addSigner(alice, generateSigner(t), "")
	eventually(t, "the second cosignature", func() bool { return f.cosignatures() == 1 })
	f.stop()
	if err := os.WriteFile(f.config.Database, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(logsign.HighWaterFor(f.config.Database).Path); err != nil {
		t.Fatal(err)
	}
	return f, alice
}

// A restored log is smaller than the witnessed tree. It can grow before the witness
// answers: then it is not smaller any more, but it is still another history. The
// restored checkpoint brings the cosignature of the witness with it.
func TestWitnessOfAnotherHistoryStopsSigning(t *testing.T) {
	for name, writes := range map[string]int{"smaller": 0, "same size": 1, "larger": 2} {
		t.Run(name, func(t *testing.T) {
			witness := newTestWitness(t, "witness.example.test")
			f, alice := restoredFolder(t, witness)
			honest := witness.answer(nil)
			if err := f.startWith(func(*Config) {}); err != nil {
				t.Fatal(err)
			}
			for range writes {
				f.addSigner(alice, generateSigner(t), "")
			}
			witness.answer(honest)
			eventually(t, "the word of the witness", func() bool { return f.app.witnessAhead.Load() != 0 })
			f.signsNothing(alice, "log_behind_witness")
			f.notReady("log_behind_witness")

			// Its silence afterwards takes nothing back.
			witness.answer(nil)
			f.logs.Reset()
			eventually(t, "another round", func() bool { return strings.Count(f.logs.String(), "nothing is signed any more") > 1 })
			f.signsNothing(alice, "log_behind_witness")
		})
	}
}

// Anybody can say a number. Only a checkpoint that this log signed may stop it.
func TestUnprovedWitnessReportOnlyWarns(t *testing.T) {
	for name, refuse := range map[string]http.HandlerFunc{
		"larger tree": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/x.tlog.size")
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, "900000000\n")
		},
		"inconsistent": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnprocessableEntity) },
	} {
		t.Run(name, func(t *testing.T) {
			good, wrong := newTestWitness(t, "good.example.test"), newTestWitness(t, "wrong.example.test")
			forged := fmt.Sprintf("scopex-test\n900000000\n%s\n\n\u2014 scopex-test %s\n",
				base64.StdEncoding.EncodeToString(make([]byte, 32)), base64.StdEncoding.EncodeToString(make([]byte, 68)))
			wrong.answer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					fmt.Fprint(w, forged)
					return
				}
				refuse(w, r)
			}))
			f := newServer(t, withWitnesses(1, good, wrong), Options{})
			good.watch(t, f)
			warned := func() bool {
				return strings.Contains(string(expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)), witnessWarning)
			}
			eventually(t, "the warning", warned)
			f.addSigner(f.login("alice"), generateSigner(t), "")
			eventually(t, "the other witness", func() bool { return f.cosignatures() == 1 })

			wrong.watch(t, f)
			eventually(t, "the end of the warning", func() bool { return !warned() })
		})
	}
}

func TestNothingIsSignedBeforeTheWitnessesAnswer(t *testing.T) {
	witness := newTestWitness(t, "witness.example.test")
	f := newServer(t, withWitnesses(1, witness), Options{})
	alice := f.login("alice")
	ready := func() bool { return f.call(http.MethodGet, "/readyz", nil, nil, nil).Code == http.StatusOK }
	restart := func(limit time.Duration) {
		t.Helper()
		f.stop()
		waitForWitnessesFor(t, limit)
		// The answer must not have to wait for the interval.
		if err := f.startWith(func(c *Config) {
			anchoring := *c.Anchoring
			anchoring.IntervalSeconds = 3600
			c.Anchoring = &anchoring
		}); err != nil {
			t.Fatal(err)
		}
	}
	restart(time.Hour)
	f.signsNothing(alice, "waiting_for_witnesses")
	f.notReady("waiting_for_witnesses")
	witness.watch(t, f)
	eventually(t, "the answer", ready)
	f.addSigner(alice, generateSigner(t), "")

	// A witness that is gone holds up the start, but not for good.
	witness.answer(nil)
	restart(time.Millisecond)
	eventually(t, "the end of the wait", ready)
	f.addSigner(alice, generateSigner(t), "")
}

// One witness is enough for the quorum here. The other is asked again for the
// same checkpoint, although nothing new is published. The bundles that are handed
// out carry what the witnesses signed.
func TestMissingWitnessIsAskedAgain(t *testing.T) {
	first, second := newTestWitness(t, "first.example.test"), newTestWitness(t, "second.example.test")
	f := newServer(t, withWitnesses(1, first, second), Options{})
	first.watch(t, f)
	x := issueOne(t, f)
	eventually(t, "the first witness", func() bool { return f.cosignatures() == 1 })
	second.watch(t, f)
	eventually(t, "the second witness", func() bool { return f.cosignatures() == 2 })
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)
	b, err := bundle.Decode(expect(t, f.tester(x.tester, http.MethodGet, "/v1/grants/"+x.grant.GrantID+"/bundle", nil), http.StatusOK))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Cosignatures) == 0 {
		t.Fatal("served bundle carries no witness cosignature")
	}
}
