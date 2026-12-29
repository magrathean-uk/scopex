package server

import (
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Finding the newest timestamped checkpoint can mean to read every checkpoint. Only a
// new timestamp or the end of the reuse time makes a request do it again, and each
// answer still carries the evidence that is stored at that moment.
func TestTimestampLookupsPerCause(t *testing.T) {
	witness := newTestWitness(t, "witness.example.test")
	calendar := pendingCalendar(t)
	answer := calendar.Config.Handler
	var open atomic.Bool
	calendar.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !open.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		answer.ServeHTTP(w, r)
	})
	f := newServer(t, func(c *Config) {
		withWitnesses(1, witness)(c)
		c.Anchoring.Calendars, c.Anchoring.BitcoinExplorer = []string{calendar.URL}, calendar.URL
		c.Anchoring.ProgressFile = filepath.Join(t.TempDir(), "anchor.progress")
	}, Options{})

	// Each request comes a microsecond after the one before, so that the time of the
	// last lookup shows whether this request made it.
	now, lookups := time.Now().UTC(), 0
	ask := func() int {
		now = now.Add(time.Microsecond)
		f.setClock(now)
		status := f.call(http.MethodGet, "/v1/log/checkpoints/timestamped", nil, nil, nil).Code
		c := &f.app.anchoring.stamped
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.known.Equal(now) {
			lookups++
		}
		return status
	}
	expectLookups := func(cause string, want int) {
		t.Helper()
		if lookups != want {
			t.Fatalf("%s: %d lookups, want %d", cause, lookups, want)
		}
		lookups = 0
	}

	first, second := ask(), ask()
	if first != http.StatusNotFound || second != http.StatusNotFound {
		t.Fatalf("a log without a timestamp answered %d and %d", first, second)
	}
	expectLookups("cold start", 1)

	open.Store(true)
	eventually(t, "the timestamp", func() bool { return ask() == http.StatusOK })
	expectLookups("new timestamp", 1)
	stamped := f.evidence("timestamped")
	if len(stamped.TimestampProof) == 0 || len(stamped.Cosignatures) != 0 {
		t.Fatalf("unexpected evidence before the witness answers: %+v", stamped)
	}

	witness.watch(t, f)
	eventually(t, "the cosignature", func() bool { return f.cosignatures() == 1 })
	if status := ask(); status != http.StatusOK {
		t.Fatalf("status %d after a cosignature", status)
	}
	expectLookups("witness-only change", 0)
	got := f.evidence("timestamped")
	if got.Checkpoint != stamped.Checkpoint || string(got.TimestampProof) != string(stamped.TimestampProof) || len(got.Cosignatures) != 1 {
		t.Fatalf("the answer after a cosignature is not current: %+v", got)
	}

	now = now.Add(stampedFor)
	if first, second := ask(), ask(); first != http.StatusOK || second != http.StatusOK {
		t.Fatalf("an expired entry answered %d and %d", first, second)
	}
	expectLookups("expired entry", 1)
}
