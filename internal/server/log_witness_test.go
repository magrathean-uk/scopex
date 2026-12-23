package server

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/logsign"
)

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
	w.late.mu.Lock()
	defer w.late.mu.Unlock()
	w.late.h = witness.Handler()
}

func (f *httpFixture) cosignatures() int {
	return len(f.evidence(fmt.Sprintf("%d/anchoring", f.head().Size)).Cosignatures)
}

// When the whole folder was restored, the record beside the database went back
// with it. Then only a witness knows that the log was longer.
func TestWitnessOfALargerTreeStopsSigning(t *testing.T) {
	witness := newTestWitness(t, "witness.example.test")
	f := newServer(t, func(c *Config) {
		c.IPPerMinute = 100000
		c.Anchoring = &AnchoringConfig{Witnesses: []WitnessConfig{witness.config}, IntervalSeconds: 1}
	}, Options{})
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
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	// The restored checkpoint brings the cosignature of the witness with it.
	eventually(t, "the word of the witness", func() bool { return f.app.witnessAhead.Load() != 0 })
	f.signsNothing(alice, "log_behind_witness")
	f.notReady("log_behind_witness")
}

// One witness is enough for the quorum here. The other is asked again for the
// same checkpoint, although nothing new is published.
func TestMissingWitnessIsAskedAgain(t *testing.T) {
	first, second := newTestWitness(t, "first.example.test"), newTestWitness(t, "second.example.test")
	f := newServer(t, func(c *Config) {
		c.IPPerMinute = 100000
		c.Anchoring = &AnchoringConfig{Witnesses: []WitnessConfig{first.config, second.config}, WitnessQuorum: 1, IntervalSeconds: 1}
	}, Options{})
	first.watch(t, f)
	f.login("alice")
	eventually(t, "the first witness", func() bool { return f.cosignatures() == 1 })
	second.watch(t, f)
	eventually(t, "the second witness", func() bool { return f.cosignatures() == 2 })
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)
}
