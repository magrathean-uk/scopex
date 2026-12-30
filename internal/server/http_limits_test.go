package server

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// waitUntil fails the test when the condition does not come true.
func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (f *httpFixture) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	return w
}

// upload is an anonymous request whose body has no known end.
func upload(remote string, body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/verify", io.NopCloser(body))
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	return r
}

// Slow uploads must not hold the work slots that a revocation status needs, and
// one client must not hold all the places for uploads.
func TestUnfinishedBodiesDoNotBlockOthers(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	head, err := tlog.ReadCheckpoint([]byte(x.bundle.Checkpoint))
	if err != nil {
		t.Fatal(err)
	}
	var uploads sync.WaitGroup
	var pipes []*io.PipeWriter
	defer func() {
		for _, pipe := range pipes {
			pipe.Close()
		}
		uploads.Wait()
	}()
	unfinished := cap(f.app.inflight)
	for i := range unfinished {
		reader, writer := io.Pipe()
		pipes = append(pipes, writer)
		uploads.Go(func() { f.serve(upload(fmt.Sprintf("198.51.100.%d:1", i/bodiesPerClient), reader)) })
	}
	waitUntil(t, "the uploads", func() bool { return f.app.gate.bodies.inUse() == unfinished })

	expect(t, f.call(http.MethodGet, "/healthz", nil, nil, nil), http.StatusOK)
	expect(t, f.call(http.MethodPost, "/v1/revocation-status", verify.RevocationQuery{V: verify.RevocationStatusVersion,
		OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest, SignerKeyIDs: []string{x.key.KeyID}, From: head.Size},
		nil, nil), http.StatusOK)
	refused := f.serve(upload("198.51.100.0:2", strings.NewReader("{}")))
	expectCode(t, refused, http.StatusServiceUnavailable, "busy")
	if refused.Header().Get("Retry-After") == "" {
		t.Fatal("busy lacks Retry-After")
	}
}

func TestHealthCheckAnswersUnderFullLoad(t *testing.T) {
	f := newServer(t, func(c *Config) { c.IPPerMinute = 1 }, Options{})
	for range cap(f.app.inflight) {
		f.app.inflight <- struct{}{}
	}
	expectCode(t, f.call(http.MethodGet, "/v1/providers", nil, nil, nil), http.StatusServiceUnavailable, "busy")
	expectCode(t, f.call(http.MethodGet, "/v1/providers", nil, nil, nil), http.StatusTooManyRequests, "rate_limited")
	expect(t, f.call(http.MethodGet, "/healthz", nil, nil, nil), http.StatusOK)
}

// unreadAnswer stands for a client that does not read its answer.
type unreadAnswer struct {
	*httptest.ResponseRecorder
	started, read chan struct{}
}

func (u unreadAnswer) Write(data []byte) (int, error) {
	u.started <- struct{}{}
	<-u.read
	return u.ResponseRecorder.Write(data)
}

func TestUnreadAnswersHoldNoWorkSlot(t *testing.T) {
	f := newServer(t, nil, Options{})
	started, read := make(chan struct{}, cap(f.app.inflight)), make(chan struct{})
	var requests sync.WaitGroup
	defer requests.Wait()
	defer close(read)
	get := func(client int) *http.Request {
		r := httptest.NewRequest(http.MethodGet, fakeOrigin+"/v1/log/entries?from=0", nil)
		r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", client)
		return r
	}
	for i := range cap(f.app.inflight) {
		requests.Go(func() {
			f.app.ServeHTTP(unreadAnswer{httptest.NewRecorder(), started, read}, get(i/answersPerClient))
		})
	}
	for range cap(f.app.inflight) {
		<-started
	}
	if n := len(f.app.inflight); n != 0 {
		t.Fatalf("%d answers that nobody reads hold a work slot", n)
	}
	expectCode(t, f.serve(get(0)), http.StatusServiceUnavailable, "busy")
	expect(t, f.serve(get(200)), http.StatusOK)
}

// Whatever anonymous clients hold, members can revoke, anybody can ask for the
// status of a grant, and a sign-in can start.
func TestAnonymousLoadLeavesRoomForRevocation(t *testing.T) {
	for name, fill := range map[string]func(*Server){
		"bodies": func(s *Server) {
			for i := range maxBodies {
				s.gate.bodies.take(fmt.Sprint(i), bodiesPerClient, maxBodies)
			}
		},
		"answers": func(s *Server) {
			for i := range maxAnswers {
				s.gate.answers.take(fmt.Sprint(i), answersPerClient, maxAnswers)
			}
		},
		"work slots": func(s *Server) {
			for range cap(s.inflight) {
				s.inflight <- struct{}{}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			x := issueOne(t, f)
			fill(f.app)

			invitation := map[string]string{"code": authz.Token()}
			made := map[string]string{"Authorization": "Bearer " + authz.Token()}
			expectCode(t, f.call(http.MethodPost, "/v1/tester/invitations", invitation, made, nil), http.StatusServiceUnavailable, "busy")
			cookie := &http.Cookie{Name: sessionCookie, Value: authz.Token()}
			expectCode(t, f.call(http.MethodPost, "/v1/verify", []byte("{}"), nil, cookie), http.StatusServiceUnavailable, "busy")

			if w := f.tester(x.tester, http.MethodPost, "/v1/tester/invitations", invitation); w.Code == http.StatusServiceUnavailable {
				t.Fatalf("a tester is refused: %s", w.Body)
			}
			expect(t, f.call(http.MethodGet, "/v1/login/fake", nil, nil, nil), http.StatusFound)
			expect(t, f.call(http.MethodPost, "/v1/revocation-status", verify.RevocationQuery{V: verify.RevocationStatusVersion,
				OrgID: x.org.org, GrantDigest: x.bundle.Issue.Entry.GrantDigest, SignerKeyIDs: []string{x.key.KeyID},
				From: x.bundle.Issue.Proof.Index + 1}, nil, nil), http.StatusOK)
			request, _ := f.revocation(x.org, x.private, x.key.KeyID, x.grant.GrantID)
			expect(t, f.org(x.org, http.MethodPost, "/v1/org/grants/"+x.grant.GrantID+"/revoke", request), http.StatusOK)

			// One organisation cannot use up what is kept for all.
			members := reservation{&f.app.gate.members, x.org.org, 4, 64}
			for {
				release, ok := members.take(forWork)
				if !ok {
					break
				}
				defer release()
			}
			if n := f.app.gate.members[forWork].inUse(); n != members.perHolder {
				t.Fatalf("one organisation holds %d places", n)
			}
		})
	}
}

func TestClientsOfOneIPv6SiteShareALimit(t *testing.T) {
	var places clientSlots
	var held []func()
	for i := 0; ; i++ {
		release, ok := places.take(clientKey(fmt.Sprintf("2001:db8:0:%x::1", i)), 4, 100)
		if !ok {
			break
		}
		held = append(held, release)
	}
	if len(held) != 16 {
		t.Fatalf("one /48 holds %d places, want 16", len(held))
	}
	if _, ok := places.take(clientKey("2001:db8:1::1"), 4, 100); !ok {
		t.Fatal("another site is refused")
	}
	for _, release := range held {
		release()
		release()
	}
	if _, ok := places.take(clientKey("2001:db8::1"), 4, 100); !ok || places.inUse() != 2 {
		t.Fatalf("%d places in use after the release", places.inUse())
	}
}

func TestQuotaNamesNoWaitThatIsNotKnown(t *testing.T) {
	for want, err := range map[string]error{"": errQuota, "90": dailyLimitError{90 * time.Second}} {
		w := httptest.NewRecorder()
		w.Header().Set("X-Request-ID", "test") // for expect
		failed(w, httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/org/drafts", nil), err)
		expectCode(t, w, http.StatusTooManyRequests, "quota_exceeded")
		if got := w.Header().Get("Retry-After"); got != want {
			t.Errorf("Retry-After %q, want %q", got, want)
		}
	}
}

// deadlineRecorder stands for a connection.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	write     time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(at time.Time) error {
	d.write = at
	return nil
}

func (d *deadlineRecorder) SetReadDeadline(at time.Time) error {
	d.deadlines = append(d.deadlines, at)
	return nil
}

type stalled struct{}

func (stalled) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func TestBodyHasItsOwnTimeLimit(t *testing.T) {
	f := newServer(t, nil, Options{})
	late := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	f.app.ServeHTTP(late, upload("192.0.2.1:1", stalled{}))
	expectCode(t, late.ResponseRecorder, http.StatusRequestTimeout, "request_timeout")
	if len(late.deadlines) != 1 || time.Until(late.deadlines[0]) > bodyTimeout {
		t.Fatalf("read deadlines of a stalled body: %v", late.deadlines)
	}
	// A deadline left in place would cancel the work on a request that is complete.
	complete := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	f.app.ServeHTTP(complete, upload("192.0.2.1:1", strings.NewReader("{}")))
	expect(t, complete.ResponseRecorder, http.StatusBadRequest)
	if len(complete.deadlines) != 2 || !complete.deadlines[1].IsZero() {
		t.Fatalf("read deadlines of a complete body: %v", complete.deadlines)
	}
	if left := time.Until(complete.write); left <= 0 || left > answerTimeout {
		t.Fatalf("the client has %s to take its answer", left)
	}
}

func TestRetryAfterIsTheTrueWait(t *testing.T) {
	f := newServer(t, func(c *Config) { c.IPPerMinute = 100 }, Options{})
	f.setClock(time.Now().UTC().Truncate(time.Second))
	challenge := f.signupChallenge()
	// Bodies that cannot succeed do not count as sign-ups.
	for range signupsPerHour + 1 {
		expect(t, f.call(http.MethodPost, "/v1/testers", []byte(`{}`), nil, nil), http.StatusBadRequest)
	}
	body := signupRequest{Name: "Tester", PublicKey: generateSigner(t).Public().(ed25519.PublicKey), Nonce: challenge.Nonce}
	for range signupsPerHour {
		expectCode(t, f.call(http.MethodPost, "/v1/testers", body, nil, nil), http.StatusBadRequest, "key_proof_invalid")
	}
	limited := f.call(http.MethodPost, "/v1/testers", body, nil, nil)
	expectCode(t, limited, http.StatusTooManyRequests, "rate_limited")
	if got := limited.Header().Get("Retry-After"); got != "360" {
		t.Fatalf("sign-up limit: Retry-After %q, want 360", got)
	}
	// Another address has a limit of its own.
	raw, err := canon.Marshal(f.signupChallenge().answer("other", generateSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/testers", strings.NewReader(string(raw)))
	other.Header.Set("Content-Type", "application/json")
	other.RemoteAddr = "198.51.100.9:1"
	expect(t, f.serve(other), http.StatusCreated)

	f.app.ipRate = authz.NewLimiter(8, 100)
	for range 8 {
		expect(t, f.call(http.MethodGet, "/v1/providers", nil, nil, nil), http.StatusOK)
	}
	limited = f.call(http.MethodGet, "/v1/providers", nil, nil, nil)
	expectCode(t, limited, http.StatusTooManyRequests, "rate_limited")
	if got := limited.Header().Get("Retry-After"); got != "8" { // 7.5 seconds, rounded up
		t.Fatalf("address limit: Retry-After %q, want 8", got)
	}
}

func TestClientAddressBehindProxy(t *testing.T) {
	s := &Server{proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::/64")}}
	for _, tc := range []struct {
		name, peer string
		realIP     []string
		want       string
	}{
		{"from the proxy", "10.0.0.7:1", []string{"203.0.113.5"}, "203.0.113.5"},
		{"from the proxy over IPv6", "[fd00::7]:1", []string{"2001:db8::5"}, "2001:db8::5"},
		{"mapped addresses", "[::ffff:10.0.0.7]:1", []string{"::ffff:203.0.113.5"}, "203.0.113.5"},
		{"from outside the range", "10.0.1.7:1", []string{"203.0.113.5"}, "10.0.1.7"},
		{"no header", "10.0.0.7:1", nil, "10.0.0.7"},
		{"repeated header", "10.0.0.7:1", []string{"203.0.113.5", "203.0.113.6"}, "10.0.0.7"},
		{"list in the header", "10.0.0.7:1", []string{"203.0.113.5, 203.0.113.6"}, "10.0.0.7"},
		{"not an address", "10.0.0.7:1", []string{"client"}, "10.0.0.7"},
		{"address with a zone", "10.0.0.7:1", []string{"fe80::1%eth0"}, "10.0.0.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, fakeOrigin+"/v1/providers", nil)
			r.RemoteAddr = tc.peer
			for _, value := range tc.realIP {
				r.Header.Add("X-Real-IP", value)
			}
			if got := s.clientIP(r); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// With a wrong proxy set-up all clients share one limit. The operator learns it
// from the log, once an hour and without the address of any client.
func TestProxyFaultsAreLogged(t *testing.T) {
	const noHeader, notTrusted = "sends no valid X-Real-IP header", "outside trusted_proxies sends forwarding headers"
	f := newServer(t, nil, Options{})
	f.app.proxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	start := time.Now().UTC()
	f.setClock(start)
	get := func(path, peer, header, value string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, fakeOrigin+path, nil)
		r.RemoteAddr = peer
		if header != "" {
			r.Header.Set(header, value)
		}
		expect(t, f.serve(r), http.StatusOK)
	}
	logged := func(message string, want int) {
		t.Helper()
		if got := strings.Count(f.logs.String(), message); got != want {
			t.Fatalf("%q was logged %d times, want %d", message, got, want)
		}
	}
	get("/v1/providers", "10.0.0.7:1", "X-Real-IP", "203.0.113.5")
	get("/v1/providers", "203.0.113.9:1", "", "")
	get("/healthz", "10.0.0.7:1", "", "")
	get("/readyz", "10.0.0.7:1", "", "")
	logged(noHeader, 0)
	logged(notTrusted, 0)
	for range 3 {
		get("/v1/providers", "10.0.0.7:1", "", "")
		get("/v1/providers", "203.0.113.9:1", "X-Forwarded-For", "203.0.113.5")
	}
	logged(noHeader, 1)
	logged(notTrusted, 1)
	f.setClock(start.Add(proxyWarningInterval))
	get("/v1/providers", "10.0.0.7:1", "", "")
	logged(noHeader, 2)
	logged(`"trusted_proxy":"10.0.0.0/24"`, 2)
	for _, address := range []string{"10.0.0.7", "203.0.113.5", "203.0.113.9"} {
		logged(address, 0)
	}
}
