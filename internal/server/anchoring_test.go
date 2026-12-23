package server

import (
	"errors"
	"net/http"
	"testing"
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
		{"", "https://mempool.space/api/block-height/358391"},
		{"https://explorer.example.test/base", "https://explorer.example.test/base/block-height/358391"},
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
