package server

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/store"
)

type entryPage struct {
	Entries  []jsontext.Value `json:"entries"`
	From     int64            `json:"from"`
	TreeSize int64            `json:"tree_size"`
}

func TestLogEntryRange(t *testing.T) {
	f := newServer(t, nil, Options{})
	issueOne(t, f)
	size := f.head().Size
	page := func(params string) entryPage {
		t.Helper()
		return decodeValue[entryPage](t, expect(t, f.call(http.MethodGet, "/v1/log/entries"+params, nil, nil, nil), http.StatusOK))
	}
	all := page("?from=0")
	if int64(len(all.Entries)) != size || all.From != 0 || all.TreeSize != size {
		t.Fatalf("%d entries from %d of %d, want %d", len(all.Entries), all.From, all.TreeSize, size)
	}
	for i, entry := range all.Entries {
		if single := expect(t, f.call(http.MethodGet, fmt.Sprintf("/v1/log/entries/%d", i), nil, nil, nil), http.StatusOK); !bytes.Equal(single, entry) {
			t.Fatalf("leaf %d differs from its own route", i)
		}
	}
	if got := page("?from=1&limit=1"); len(got.Entries) != 1 || got.From != 1 || !bytes.Equal(got.Entries[0], all.Entries[1]) {
		t.Fatalf("unexpected page %+v", got)
	}
	if got := page(fmt.Sprintf("?from=%d", size)); len(got.Entries) != 0 || got.TreeSize != size {
		t.Fatalf("unexpected page after the last leaf %+v", got)
	}
	for _, params := range []string{"", "?limit=1", "?from=-1", "?from=0&limit=0", "?from=0&limit=257", "?from=0&to=1", fmt.Sprintf("?from=%d", size+1)} {
		expectCode(t, f.call(http.MethodGet, "/v1/log/entries"+params, nil, nil, nil), http.StatusBadRequest, "invalid_request")
	}
}

// The feed of one organisation has no pages made empty by the entries of others.
func TestOrganisationFeedSkipsOtherOrganisations(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, other := f.login("alice"), f.login("other")
	for range 3 {
		f.addSigner(other, generateSigner(t), "")
	}
	f.addSigner(alice, generateSigner(t), "")
	var found []int64
	var cursor int64
	for more := true; more; {
		page := decodeValue[struct {
			Entries []publicEntry `json:"entries"`
			Cursor  int64         `json:"next_cursor"`
			More    bool          `json:"has_more"`
			Size    int64         `json:"tree_size"`
		}](t, expect(t, f.call(http.MethodGet, fmt.Sprintf("/v1/log/orgs/%s/entries?limit=1&cursor=%d", alice.org, cursor), nil, nil, nil), http.StatusOK))
		if len(page.Entries) != 1 || page.Cursor <= cursor {
			t.Fatalf("a page without an entry or progress: %+v", page)
		}
		found = append(found, page.Entries[0].Index)
		cursor, more = page.Cursor, page.More
		if !more && cursor != page.Size {
			t.Fatal("the next poll would start before the end")
		}
	}
	if len(found) != 2 || found[0] != 0 || found[1] != 5 {
		t.Fatalf("unexpected positions %v", found)
	}
}

func TestNewestTimestampedCheckpoint(t *testing.T) {
	f := newServer(t, nil, Options{})
	const path = "/v1/log/checkpoints/timestamped"
	expectCode(t, f.call(http.MethodGet, path, nil, nil, nil), http.StatusNotFound, "not_found")
	alice := f.login("alice")
	stamped := f.head()
	if err := f.app.log.Update(t.Context(), func(w store.Writer) error {
		cp, err := w.LatestCheckpoint()
		if err != nil {
			return err
		}
		cp.Extras.TimestampProof = []byte("proof")
		return w.SaveCheckpoint(cp.Signed, cp.Extras)
	}); err != nil {
		t.Fatal(err)
	}
	f.addSigner(alice, generateSigner(t), "") // Newer checkpoints have none.
	f.setClock(time.Now().Add(time.Minute))
	got := f.evidence("timestamped")
	if got.Size != stamped.Size || got.Checkpoint != stamped.Checkpoint || string(got.TimestampProof) != "proof" {
		t.Fatalf("unexpected checkpoint %+v", got)
	}
}
