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

	expectCode(t, f.call(http.MethodPost, "/v1/revocation-status", bytes.Repeat([]byte(" "), maxRevocationQuery+1), nil, nil),
		http.StatusRequestEntityTooLarge, "request_too_large")

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expect(t, post(cancelled, good), http.StatusInternalServerError)
	if err := f.app.closeLog(); err != nil {
		t.Fatal(err)
	}
	expect(t, post(t.Context(), good), http.StatusInternalServerError)
}

// Without a tree size there is nothing to prove a status against. An unsigned
// answer would read as "not revoked" to a client that forgot it.
func TestRevocationPathsNeedATreeSize(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	digest := encodeURL(x.bundle.Issue.Entry.GrantDigest[:])
	org := "/v1/log/orgs/" + x.org.org
	for _, path := range []string{
		org + "/grants/" + digest + "/revocation",
		org + "/keys/" + x.key.KeyID + "/revocation",
		org + "/keys/" + x.key.KeyID + "/revocation?grant=" + digest,
		org + "/keys/" + x.key.KeyID + "/revocation?from=1",
	} {
		expectCode(t, f.call(http.MethodGet, path, nil, nil, nil), http.StatusBadRequest, "invalid_request")
	}
}

// A record that a logged grant needs is missing or changed: that is a fault of
// the server's log, and an answer that blames the query would hide it.
func TestDamagedLogIsAServerFailure(t *testing.T) {
	for name, damage := range map[string]string{
		"revocation that points elsewhere": `UPDATE signer_keys SET revoke_idx=0`,
		"missing signer key":               `DELETE FROM signer_keys`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			x := issueOne(t, f)
			head, err := tlog.ReadCheckpoint([]byte(x.bundle.Checkpoint))
			if err != nil {
				t.Fatal(err)
			}
			f.exec(damage)
			expectCode(t, f.call(http.MethodPost, "/v1/revocation-status", verify.RevocationQuery{V: verify.RevocationStatusVersion,
				OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest, SignerKeyIDs: []string{x.key.KeyID}, From: head.Size},
				nil, nil), http.StatusInternalServerError, "internal_error")
		})
	}
}
