package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const issuedTarget = "portal.one.example.test"

func (f *httpFixture) verdict(body map[string]any) verify.Verdict {
	f.t.Helper()
	return decodeValue[verify.Verdict](f.t, expect(f.t, f.call(http.MethodPost, "/v1/verify", body, nil, nil), http.StatusOK))
}

func TestVerifyChecksTheActivity(t *testing.T) {
	f := newServer(t, nil, Options{Resolver: fakeResolver{}})
	x := issueOne(t, f)
	token := decodeValue[presenterToken](t, expect(t,
		f.tester(x.tester, http.MethodPost, "/v1/grants/"+x.grant.GrantID+"/presenters", nil), http.StatusCreated))
	for name, source := range map[string]map[string]any{
		"bundle":    {"bundle": jsontext.Value(x.raw)},
		"presenter": {"grant_id": x.grant.GrantID, "presenter_token": token.Token},
	} {
		for _, tc := range []struct {
			activity string
			status   verify.Status
			reason   verify.Reason
		}{
			{"", verify.Valid, verify.ActivityUnchecked},
			{string(grant.Recon), verify.Valid, ""},
			{string(grant.DoS), verify.ActivityNotAuthorised, verify.ActivityNotListed},
			{"everything", verify.ActivityNotAuthorised, verify.ActivityInvalid},
		} {
			body := map[string]any{"target": issuedTarget}
			for key, value := range source {
				body[key] = value
			}
			if tc.activity != "" {
				body["activity"] = tc.activity
			}
			got := f.verdict(body)
			if got.Status != tc.status || (tc.reason != "" && !slices.Contains(got.Reasons, tc.reason)) ||
				slices.Contains(got.Reasons, verify.ActivityUnchecked) != (tc.activity == "") {
				t.Errorf("%s, activity %q: %s %v", name, tc.activity, got.Status, got.Reasons)
			}
		}
	}
}

func TestVerifyReadsAPDF(t *testing.T) {
	f := newServer(t, nil, Options{Resolver: fakeResolver{}})
	x := issueOne(t, f)
	pdf, err := pdfcarrier.Build(t.Context(), x.raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.verdict(map[string]any{"pdf": pdf, "target": issuedTarget, "activity": "recon"}); got.Status != verify.Valid {
		t.Fatalf("PDF: %s %v", got.Status, got.Reasons)
	}
	got := f.verdict(map[string]any{"pdf": []byte("%PDF-1.7 with no bundle"), "target": issuedTarget})
	if got.Status != verify.Invalid || !slices.Equal(got.Reasons, []verify.Reason{verify.SchemaInvalid}) {
		t.Fatalf("PDF without a bundle: %s %v", got.Status, got.Reasons)
	}
	for name, body := range map[string]map[string]any{
		"both":             {"pdf": pdf, "bundle": jsontext.Value(x.raw), "target": issuedTarget},
		"PDF and grant ID": {"pdf": pdf, "grant_id": x.grant.GrantID, "target": issuedTarget},
		"neither":          {"target": issuedTarget},
	} {
		if w := f.call(http.MethodPost, "/v1/verify", body, nil, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", name, w.Code)
		}
	}
}

// The log's word alone does not make a key domain-control: DNS has to back it at
// the time of the check.
func TestVerifyAsksDNSForTheSigningKey(t *testing.T) {
	private := generateSigner(t)
	fingerprint := canon.Sum(private.Public().(ed25519.PublicKey))
	records := fakeResolver{"_scopex.one.example.test.": {verify.DNSKeyRecordPrefix + base64.StdEncoding.EncodeToString(fingerprint[:])}}
	f := newServer(t, nil, Options{Resolver: records})
	alice := f.login("alice")
	key := f.addSigner(alice, private, "one.example.test")
	tester, _ := f.signup("DNS Team")
	raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
	issued := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts/"+decodeValue[grant.Grant](t, raw).GrantID+"/sign",
		signedGrant(t, private, key.KeyID, raw)), http.StatusOK)
	body := map[string]any{"bundle": jsontext.Value(issued), "target": issuedTarget}

	got := f.verdict(body)
	if got.IdentityBasis != verify.IdentityDNSVerified || len(got.Signers) != 1 || got.Signers[0].Level != tlog.SignerDomainControl {
		t.Fatalf("key listed in DNS: %s %+v %v", got.IdentityBasis, got.Signers, got.Reasons)
	}
	delete(records, "_scopex.one.example.test.")
	got = f.verdict(body)
	if got.IdentityBasis != verify.IdentityOperatorAttested || got.Signers[0].Level != tlog.IDPMember {
		t.Fatalf("key no longer in DNS: %s %+v %v", got.IdentityBasis, got.Signers, got.Reasons)
	}
}

type waitingResolver struct {
	asked  atomic.Int64
	answer chan struct{}
}

func (w *waitingResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if name == "_scopex.one.example.test." { // once for each verification
		w.asked.Add(1)
	}
	<-w.answer
	return nil, nil
}

func verifyFrom(t *testing.T, remote string, body map[string]any) *http.Request {
	t.Helper()
	raw, err := canon.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/verify", strings.NewReader(string(raw)))
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	return r
}

// The pool has eight database connections. Verifications that take their time
// must hold none of them, nor a place that another verification needs.
func TestSlowVerificationHoldsNothingOthersNeed(t *testing.T) {
	resolver := &waitingResolver{answer: make(chan struct{})}
	f := newServer(t, nil, Options{Resolver: resolver})
	x := issueOne(t, f)
	var requests sync.WaitGroup
	defer requests.Wait()
	defer close(resolver.answer)
	const waiting = maxVerifications + 1
	for i := range waiting {
		r := verifyFrom(t, fmt.Sprintf("198.51.100.%d:1", i), map[string]any{"bundle": jsontext.Value(x.raw), "target": issuedTarget})
		requests.Go(func() {
			if w := f.serve(r); w.Code != http.StatusOK {
				t.Errorf("HTTP %d %s", w.Code, w.Body)
			}
		})
		waitUntil(t, "the DNS question", func() bool { return resolver.asked.Load() == int64(i+1) })
	}
	if n := f.app.gate.verifications.inUse(); n != 0 {
		t.Fatalf("%d verifications hold a place while they wait for DNS", n)
	}
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusOK)
}

// Verifications that wait for DNS keep a work slot, so they must stay few.
func TestVerificationsWaitingForDNSAreFew(t *testing.T) {
	resolver := &waitingResolver{answer: make(chan struct{})}
	f := newServer(t, nil, Options{Resolver: resolver})
	x := issueOne(t, f)
	body := map[string]any{"bundle": jsontext.Value(x.raw), "target": issuedTarget}
	var requests sync.WaitGroup
	defer requests.Wait()
	defer close(resolver.answer)
	for i := range verificationsPerClient {
		r := verifyFrom(t, "198.51.100.1:1", body)
		requests.Go(func() { f.serve(r) })
		waitUntil(t, "the DNS question", func() bool { return resolver.asked.Load() == int64(i+1) })
	}
	expectCode(t, f.serve(verifyFrom(t, "198.51.100.1:1", body)), http.StatusServiceUnavailable, "busy")
	for i := range maxStarted - verificationsPerClient {
		if _, ok := f.app.gate.started.take(fmt.Sprint(i), verificationsPerClient, maxStarted); !ok {
			t.Fatal("no place left too early")
		}
	}
	expectCode(t, f.serve(verifyFrom(t, "198.51.100.2:1", body)), http.StatusServiceUnavailable, "busy")
	if maxStarted > cap(f.app.inflight)/2 {
		t.Fatalf("%d waiting verifications could take most of the %d work slots", maxStarted, cap(f.app.inflight))
	}
}

func TestVerificationsAreLimited(t *testing.T) {
	f := newServer(t, nil, Options{Resolver: fakeResolver{}})
	x := issueOne(t, f)
	body := map[string]any{"bundle": jsontext.Value(x.raw), "target": issuedTarget}
	for range verificationsPerClient {
		release, ok := f.app.gate.verifications.take("198.51.100.1", verificationsPerClient, maxVerifications)
		if !ok {
			t.Fatal("no place left too early")
		}
		defer release()
	}
	refused := f.serve(verifyFrom(t, "198.51.100.1:1", body))
	expectCode(t, refused, http.StatusServiceUnavailable, "busy")
	if refused.Header().Get("Retry-After") == "" {
		t.Fatal("busy lacks Retry-After")
	}
	expect(t, f.serve(verifyFrom(t, "198.51.100.2:1", body)), http.StatusOK)
	if n := f.app.gate.verifications.inUse(); n != verificationsPerClient {
		t.Fatalf("%d places in use after the verification", n)
	}
}

// A log that cannot answer is the server's failure, not a property of the grant.
func TestVerifyReportsADamagedLog(t *testing.T) {
	f := newServer(t, nil, Options{Resolver: fakeResolver{}})
	x := issueOne(t, f)
	f.exec("UPDATE signer_keys SET revoke_idx=0 WHERE key_id=?", x.key.KeyID)
	expectCode(t, f.call(http.MethodPost, "/v1/verify", map[string]any{"bundle": jsontext.Value(x.raw), "target": issuedTarget},
		nil, nil), http.StatusInternalServerError, "internal_error")
	if !strings.Contains(f.logs.String(), `"cause":"`+store.ErrInconsistent.Error()+`"`) {
		t.Fatal("the cause is not logged")
	}
}

type presenterToken struct {
	ID        string    `json:"token_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Each owner can see and end what the other one created.
func TestOwnersShareControlOfPresenterTokens(t *testing.T) {
	f := newServer(t, nil, Options{Resolver: fakeResolver{}})
	x := issueOne(t, f)
	uri := "/v1/grants/" + x.grant.GrantID + "/presenters"
	issue := func(w *httptest.ResponseRecorder) presenterToken {
		t.Helper()
		return decodeValue[presenterToken](t, expect(t, w, http.StatusCreated))
	}
	list := func(w *httptest.ResponseRecorder) map[string]string {
		t.Helper()
		creators := make(map[string]string)
		for _, p := range decodeValue[struct {
			Presenters []presenterView `json:"presenters"`
		}](t, expect(t, w, http.StatusOK)).Presenters {
			creators[p.ID] = p.Creator
			if p.ExpiresAt.Before(time.Now()) {
				t.Fatalf("listed token expired at %s", p.ExpiresAt)
			}
		}
		return creators
	}
	usable := func(token presenterToken, status int) {
		t.Helper()
		expect(t, f.call(http.MethodPost, "/v1/verify", map[string]string{"grant_id": x.grant.GrantID,
			"presenter_token": token.Token, "target": issuedTarget}, nil, nil), status)
	}
	byTester := issue(f.tester(x.tester, http.MethodPost, uri, nil))
	byOrg := issue(f.org(x.org, http.MethodPost, uri, nil))
	for _, w := range []*httptest.ResponseRecorder{f.org(x.org, http.MethodGet, uri, nil), f.tester(x.tester, http.MethodGet, uri, nil)} {
		if strings.Contains(w.Body.String(), byTester.Token) || strings.Contains(w.Body.String(), byOrg.Token) {
			t.Fatal("the list holds a token")
		}
		if got := list(w); len(got) != 2 || got[byTester.ID] != "tester" || got[byOrg.ID] != "organisation" {
			t.Fatalf("presenters %v", got)
		}
	}
	other := f.login("other")
	expect(t, f.org(other, http.MethodGet, uri, nil), http.StatusNotFound)
	expect(t, f.org(other, http.MethodDelete, uri, nil), http.StatusNotFound)

	expect(t, f.org(x.org, http.MethodDelete, uri+"/"+byTester.ID, nil), http.StatusNoContent)
	expect(t, f.org(x.org, http.MethodDelete, uri+"/"+byTester.ID, nil), http.StatusNotFound)
	usable(byTester, http.StatusNotFound)
	usable(byOrg, http.StatusOK)

	byTester = issue(f.tester(x.tester, http.MethodPost, uri, nil))
	expect(t, f.tester(x.tester, http.MethodDelete, uri, nil), http.StatusNoContent)
	usable(byTester, http.StatusNotFound)
	usable(byOrg, http.StatusNotFound)
	if got := list(f.org(x.org, http.MethodGet, uri, nil)); len(got) != 0 {
		t.Fatalf("presenters after the end of all: %v", got)
	}
	for _, action := range []string{"grant.presenter.add", "grant.presenter.revoke"} {
		if n := f.count(`SELECT count(*) FROM server_audit WHERE action=? AND resource=?`, action, x.grant.GrantID+"/"+byOrg.ID); n != 1 {
			t.Fatalf("%s: %d audit rows name the token", action, n)
		}
	}
}

func TestPresenterLimitIsAQuota(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	uri := "/v1/grants/" + x.grant.GrantID + "/presenters"
	for range maxPresenters {
		expect(t, f.tester(x.tester, http.MethodPost, uri, nil), http.StatusCreated)
	}
	first := f.count(`SELECT min(expires) FROM server_presenters`)
	at := time.Unix(int64(first), 0).Add(-90 * time.Minute)
	f.setClock(at)
	refused := f.tester(x.tester, http.MethodPost, uri, nil)
	expectCode(t, refused, http.StatusTooManyRequests, "quota_exceeded")
	if got := refused.Header().Get("Retry-After"); got != "5400" {
		t.Fatalf("Retry-After %q, want the 90 minutes until the first token expires", got)
	}
}
