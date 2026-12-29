package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/magrathean-uk/scopex/internal/store"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestBitcoinExplorerAddress(t *testing.T) {
	var requested string
	original := http.DefaultTransport
	http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
		requested = req.URL.String()
		return nil, errors.New("no network in this test")
	})
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, test := range []struct{ configured, want string }{
		{"", "https://mempool.space/api/blocks/tip/height"},
		{"https://explorer.example.test/base", "https://explorer.example.test/base/blocks/tip/height"},
	} {
		a, err := newAnchoring(&AnchoringConfig{
			Calendars: []string{"https://calendar.example.test"}, BitcoinExplorer: test.configured,
		}, "test.sqlite", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.anchor.Headers.Header(t.Context(), 358391); err == nil || requested != test.want {
			t.Errorf("explorer %q: requested %q, want %q (%v)", test.configured, requested, test.want, err)
		}
	}
}

func TestWitnessQuorumNeedsWitnesses(t *testing.T) {
	if _, err := newAnchoring(&AnchoringConfig{WitnessQuorum: 1}, "test.sqlite", nil); err == nil {
		t.Fatal("accepted a witness quorum without witnesses")
	}
}

// Cosignatures that could not be stored are no fault of the witnesses, and the log
// line of a witness that failed still says whether the others met the quorum.
func TestUnsavedCosignaturesAreLoggedAsSuch(t *testing.T) {
	const notSaved, missing = `"msg":"witness cosignatures not saved"`, `"msg":"witness did not cosign"`
	for _, test := range []struct {
		name      string
		witnesses []bool // Whether each one answers.
		quorum    int
		want      []string // One text for each line.
	}{
		{"quorum met", []bool{true}, 1, []string{notSaved}},
		{"quorum met without one witness", []bool{true, false}, 1, []string{notSaved, missing}},
		{"quorum not met", []bool{true, false}, 2, []string{notSaved, missing}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			issueOne(t, f)
			cfg := &AnchoringConfig{WitnessQuorum: test.quorum}
			for i, answers := range test.witnesses {
				witness := newTestWitness(t, fmt.Sprintf("witness%d.example.test", i+1))
				if answers {
					witness.watch(t, f)
				}
				cfg.Witnesses = append(cfg.Witnesses, witness.config)
			}
			a, err := newAnchoring(cfg, f.config.Database, f.app.log)
			if err != nil {
				t.Fatal(err)
			}
			f.app.anchoring, f.app.cfg.Anchoring = a, cfg
			before := len(f.logs.String())
			var full atomic.Bool
			full.Store(true)
			round := cosigning{heard: make(map[int]bool), doubtful: make(map[int]bool)}
			if err := f.app.cosignRound(t.Context(), fullDisk{f.app.log, &full}, &round); err != nil {
				t.Fatal(err)
			}
			if round.complete != "" {
				t.Error("the checkpoint counts as cosigned by all, so nothing would be saved later")
			}
			lines := strings.Split(strings.TrimSpace(f.logs.String()[before:]), "\n")
			if len(lines) != len(test.want) {
				t.Fatalf("wrong lines: %q", lines)
			}
			met := fmt.Sprintf(`"quorum_met":%v`, len(test.witnesses) == 1 || test.quorum == 1)
			for i, line := range lines {
				if !strings.Contains(line, test.want[i]) || !strings.Contains(line, met) || strings.Contains(line, (&store.Error{Code: 13}).Error()) != (test.want[i] == notSaved) {
					t.Errorf("wrong line: %s", line)
				}
			}
		})
	}
}
