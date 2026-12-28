package server

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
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

// A log that went back under the running server may lack the revocation.
func TestStatusOfALogBehindItsRecordIsRefused(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	q := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest,
		SignerKeyIDs: []string{x.key.KeyID}, From: x.bundle.Issue.Proof.Index + 1}
	expect(t, f.call(http.MethodPost, "/v1/revocation-status", q, nil, nil), http.StatusOK)
	published := tlog.Head{Origin: f.config.LogOrigin, Size: f.head().Size + 1, Time: time.Now().UTC().Truncate(time.Second)}
	if err := f.app.highWater.Record(published); err != nil {
		t.Fatal(err)
	}
	expectCode(t, f.call(http.MethodPost, "/v1/revocation-status", q, nil, nil), http.StatusInternalServerError, "internal_error")
	expectCode(t, f.call(http.MethodPost, "/v1/verify", map[string]any{"bundle": jsontext.Value(x.raw), "target": issuedTarget}, nil, nil),
		http.StatusInternalServerError, "internal_error")
	f.notReady("log_rolled_back")
}

// writeDuringView lets a write end after the snapshot of the first view was taken.
type writeDuringView struct {
	store.Store
	write *func()
}

func (s writeDuringView) View(ctx context.Context, fn func(store.Reader) error) error {
	write := *s.write
	*s.write = nil
	return s.Store.View(ctx, func(r store.Reader) error {
		if write != nil {
			if _, err := r.LeafCount(); err != nil {
				return err
			}
			write()
		}
		return fn(r)
	})
}

func TestStatusDuringAWrite(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	before := f.head().Size
	write := func() { f.addSigner(x.org, generateSigner(t), "") }
	f.app.log = writeDuringView{f.app.log, &write}
	q := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest,
		SignerKeyIDs: []string{x.key.KeyID}, From: x.bundle.Issue.Proof.Index + 1}
	expect(t, f.call(http.MethodPost, "/v1/revocation-status", q, nil, nil), http.StatusOK)
	if f.head().Size != before+1 {
		t.Fatal("nothing was written meanwhile")
	}
}

// countedGrants counts the views and the reads of a grant's status in them.
type countedGrants struct {
	store.Store
	views, reads *int
}

type countedGrantReader struct {
	store.Reader
	reads *int
}

func (s countedGrants) View(ctx context.Context, fn func(store.Reader) error) error {
	*s.views++
	return s.Store.View(ctx, func(r store.Reader) error { return fn(countedGrantReader{r, s.reads}) })
}

func (r countedGrantReader) GrantStatus(orgID string, digest canon.Digest) (store.Record, *store.Record, error) {
	*r.reads++
	return r.Reader.GrantStatus(orgID, digest)
}

// Each snapshot reads the grant once, and each request takes its own snapshots.
func TestStatusReadsTheGrantOncePerSnapshot(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	var views, reads int
	f.app.log = countedGrants{f.app.log, &views, &reads}
	from := x.bundle.Issue.Proof.Index + 1
	q := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest,
		SignerKeyIDs: []string{x.key.KeyID}, From: from}
	unknown := q
	unknown.GrantDigest[0] ^= 1
	path := fmt.Sprintf("/v1/log/orgs/%s/grants/%s/revocation?from=%d", x.org.org, encodeURL(q.GrantDigest[:]), from)
	for _, tc := range []struct {
		name, method, path string
		body               any
		status, snapshots  int
	}{
		{"query", http.MethodPost, "/v1/revocation-status", q, http.StatusOK, 1},
		{"same query again", http.MethodPost, "/v1/revocation-status", q, http.StatusOK, 1},
		{"unknown grant", http.MethodPost, "/v1/revocation-status", unknown, http.StatusNotFound, 1},
		// The first snapshot finds the signers, the second one answers.
		{"path", http.MethodGet, path, nil, http.StatusOK, 2},
	} {
		views, reads = 0, 0
		expect(t, f.call(tc.method, tc.path, tc.body, nil, nil), tc.status)
		if views != tc.snapshots || reads != tc.snapshots {
			t.Errorf("%s: %d snapshots and %d reads of the grant, want %d of each", tc.name, views, reads, tc.snapshots)
		}
	}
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
