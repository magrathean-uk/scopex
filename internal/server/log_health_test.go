package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/store"
)

func (f *httpFixture) notReady(check string) {
	f.t.Helper()
	f.logs.Reset()
	expectCode(f.t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusServiceUnavailable, "not_ready")
	if logs := f.logs.String(); !strings.Contains(logs, `"check":"`+check+`"`) {
		f.t.Fatalf("the failed check is not named %s: %s", check, logs)
	}
}

// signsNothing asks for each kind of signature that the log key makes.
func (f *httpFixture) signsNothing(c cookieHeader, code string) {
	f.t.Helper()
	before := f.head()
	expectCode(f.t, f.enrol(c, generateSigner(f.t), ""), http.StatusServiceUnavailable, code)
	digest := encodeURL(make([]byte, 32))
	for _, path := range []string{
		"/v1/log/orgs/" + c.org + "/grants/" + digest + "/revocation?from=1",
		"/v1/log/orgs/" + c.org + "/keys/key/revocation?from=1&grant=" + digest,
	} {
		expectCode(f.t, f.call(http.MethodGet, path, nil, nil, nil), http.StatusServiceUnavailable, code)
	}
	expectCode(f.t, f.call(http.MethodPost, "/v1/revocation-status", map[string]int{}, nil, nil), http.StatusServiceUnavailable, code)
	if f.head().Checkpoint != before.Checkpoint {
		f.t.Fatal("a checkpoint was signed")
	}
}

// A key whose table row lost its revocation would be answered with a signed "not
// revoked". No request can see that; only the audit of the whole log does.
func TestFailedAuditStopsSigning(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	revoke := "/v1/org/grants/" + x.grant.GrantID + "/revoke"
	request, _ := f.revocation(x.org, x.private, x.key.KeyID, x.grant.GrantID)
	expect(t, f.org(x.org, http.MethodPost, revoke, request), http.StatusOK)
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/"+x.key.KeyID+"/revoke", nil), http.StatusOK)
	f.exec("UPDATE signer_keys SET revoke_idx=NULL")
	f.stop()
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the audit to fail", f.app.auditFailed.Load)
	f.signsNothing(x.org, "log_damaged")
	// A repeated revocation writes nothing, but its answer is signed as well.
	expectCode(t, f.org(x.org, http.MethodPost, revoke, request), http.StatusServiceUnavailable, "log_damaged")
	f.notReady("log_damaged")
}

type fullDisk struct {
	store.Store
	full *atomic.Bool
}

func (d fullDisk) Update(ctx context.Context, fn func(store.Writer) error) error {
	if d.full.Load() {
		return &store.Error{Code: 13}
	}
	return d.Store.Update(ctx, fn)
}

// A server that can no longer write is not ready, and says why once. It becomes
// ready again without a request that writes, because it may get none.
func TestFullDiskFailsReadiness(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	var full atomic.Bool
	watched := f.app.log.(watchedStore)
	f.app.log = watchedStore{fullDisk{watched.Store, &full}, watched.after}
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)

	full.Store(true)
	f.logs.Reset()
	w := f.enrol(alice, generateSigner(t), "")
	expectCode(t, w, http.StatusInternalServerError, "internal_error")
	logged := 0
	for line := range strings.Lines(f.logs.String()) {
		if strings.Contains(line, `"sqlite_code":13`) {
			logged++
			if !strings.Contains(line, "SQLITE_FULL") || !strings.Contains(line, w.Header().Get("X-Request-ID")) {
				t.Fatalf("the cause is not tied to its request: %s", line)
			}
		}
	}
	if logged != 1 {
		t.Fatalf("the cause is logged %d times: %s", logged, f.logs.String())
	}
	f.notReady("database_write")

	full.Store(false)
	f.setClock(time.Now().Add(time.Minute))
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)
}

// On a full disk a small write can still fit where a revocation does not, so it is
// no sign that the server can revoke again.
func TestSmallWriteDoesNotEndAFullDisk(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	// The limit belongs to a connection. It stops this one like a full disk.
	f.app.state.SetMaxOpenConns(1)
	f.exec("VACUUM") // leaves no free pages
	f.exec(fmt.Sprintf("PRAGMA max_page_count=%d", f.count("PRAGMA page_count")+8))
	eventually(t, "the database to be full", func() bool {
		return f.org(x.org, http.MethodPost, "/v1/org/drafts", draftData(t, "", x.tester.TesterID)).Code == http.StatusInternalServerError
	})
	// Now there is room for small writes, but not for a revocation.
	f.exec(fmt.Sprintf("PRAGMA max_page_count=%d", f.count("PRAGMA page_count")+20))
	now := time.Now()
	for range 3 {
		now = now.Add(time.Minute)
		f.setClock(now)
		f.notReady("database_write")
		if err := f.app.log.Update(t.Context(), func(w store.Writer) error {
			cp, err := w.LatestCheckpoint()
			if err != nil {
				return err
			}
			return w.SaveCheckpoint(cp.Signed, cp.Extras)
		}); err != nil {
			t.Fatal(err)
		}
		f.notReady("database_write")
	}

	f.exec("PRAGMA max_page_count=1000000")
	f.setClock(now.Add(time.Minute))
	for range 2 {
		expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)
	}
	if left := f.count("SELECT count(*) FROM sqlite_schema WHERE name='server_probe'"); left != 0 {
		t.Fatal("the scratch table is still there")
	}
}

func TestClockBehindTheHeadIsNotReady(t *testing.T) {
	f := newServer(t, nil, Options{})
	f.login("alice")
	f.setClock(time.Now().Add(-24 * time.Hour))
	f.notReady("clock")
}
