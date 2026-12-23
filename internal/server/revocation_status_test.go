package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// Only a fault of the query itself is the client's error. A failure of the
// store must show up as a server error, or nobody sees it.
func TestRevocationStatusSeparatesClientAndServerErrors(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	head, err := tlog.ReadCheckpoint([]byte(x.bundle.Checkpoint))
	if err != nil {
		t.Fatal(err)
	}
	good := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: x.org.org,
		GrantDigest: x.bundle.Issue.Entry.GrantDigest, SignerKeyIDs: []string{x.key.KeyID}, From: head.Size}
	post := func(ctx context.Context, q verify.RevocationQuery) *httptest.ResponseRecorder {
		raw, err := canon.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, fakeOrigin+"/v1/revocation-status", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.app.ServeHTTP(w, r)
		return w
	}
	expect(t, post(t.Context(), good), http.StatusOK)

	beyond, otherSigner := good, good
	beyond.From = head.Size + 100
	otherSigner.SignerKeyIDs = []string{"other"}
	for _, q := range []verify.RevocationQuery{beyond, otherSigner} {
		if body := expect(t, post(t.Context(), q), http.StatusBadRequest); !strings.Contains(string(body), "invalid_request") {
			t.Fatalf("query fault answered %s", body)
		}
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expect(t, post(cancelled, good), http.StatusInternalServerError)
	if err := f.app.closeLog(); err != nil {
		t.Fatal(err)
	}
	expect(t, post(t.Context(), good), http.StatusInternalServerError)
}
