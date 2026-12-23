package remote

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func open(t *testing.T, origin string) *Client {
	t.Helper()
	c, err := New(origin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestFailures(t *testing.T) {
	const token, private = "made-up-token", "private-grant-id"
	var otherCalls atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherCalls.Add(1) }))
	t.Cleanup(other.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("the bearer token did not arrive")
		}
		switch strings.TrimSuffix(r.URL.Path, "/"+private) {
		case "/redirect":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case "/declared-large":
			fmt.Fprint(w, strings.Repeat("x", 1025))
		case "/streamed-large":
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat("x", 1025))
		case "/cut":
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "x")
		case "/limited":
			http.Error(w, private, http.StatusTooManyRequests)
		case "/down":
			http.Error(w, private, http.StatusServiceUnavailable)
		case "/missing":
			http.Error(w, private, http.StatusNotFound)
		case "/good":
			fmt.Fprint(w, strings.Repeat("x", 1024))
		case "/created":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, "x")
		}
	}))
	t.Cleanup(server.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	client := open(t, server.URL)
	for name, tc := range map[string]struct {
		client *Client
		path   string
		want   error
		status int
		class  string
	}{
		"redirect":              {client, "/redirect", ErrRefused, 307, "status"},
		"declared large answer": {client, "/declared-large", ErrInvalidAnswer, 200, "too-large"},
		"streamed large answer": {client, "/streamed-large", ErrInvalidAnswer, 200, "too-large"},
		"answer cut short":      {client, "/cut", ErrUnreachable, 200, "other"},
		"rate limit":            {client, "/limited", ErrRateLimited, 429, "status"},
		"server down":           {client, "/down", ErrUnreachable, 503, "status"},
		"unknown route":         {client, "/missing", ErrRefused, 404, "status"},
		"nobody listens":        {open(t, gone.URL), "/good", ErrUnreachable, 0, "connection"},
	} {
		_, err := tc.client.Do(t.Context(), Request{Method: http.MethodGet, Path: tc.path + "/" + private, Token: token, Limit: 1024})
		var failed *Error
		if !errors.Is(err, tc.want) || !errors.As(err, &failed) || failed.Status != tc.status || failed.Class != tc.class {
			t.Errorf("%s: got %+v", name, err)
			continue
		}
		for _, secret := range []string{token, private, server.URL} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error repeats a private value: %v", name, err)
			}
		}
	}
	if otherCalls.Load() != 0 {
		t.Error("followed a redirect")
	}
	data, err := client.Do(t.Context(), Request{Method: http.MethodGet, Path: "/good", Token: token, Limit: 1024})
	if err != nil || len(data) != 1024 {
		t.Errorf("an answer of the largest size failed: %d bytes, %v", len(data), err)
	}
	data, err = client.Do(t.Context(), Request{Method: http.MethodPost, Path: "/created", Token: token, Limit: 1024})
	if err != nil || string(data) != "x" {
		t.Errorf("a 201 answer failed: %q, %v", data, err)
	}
}

// silent is a server that takes a request and never answers.
type silent struct{}

func (silent) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// Of an error answer only words in the form of the API may get through, because
// callers show and log them.
func TestRefusalKeepsOnlyKnownForms(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		retryAfter string
		body       string
		want       Error
		field      string
	}{
		"code": {409, "", `{"error":"request_key_reused","request_id":"req-1"}`,
			Error{Kind: ErrRefused, Code: "request_key_reused"}, ""},
		"field": {400, "", `{"error":"invalid_draft","field":"targets","index":2,"reason":"invalid_domain"}`,
			Error{Kind: ErrRefused, Code: "invalid_draft"}, "targets[2]: is not a valid DNS host name"},
		"field without index": {400, "", `{"error":"invalid_draft","field":"tester.name","reason":"required"}`,
			Error{Kind: ErrRefused, Code: "invalid_draft"}, "tester.name: is required"},
		"wait":          {429, "7200", `{"error":"quota_exceeded"}`, Error{Kind: ErrRateLimited, Code: "quota_exceeded", RetryAfter: 2 * time.Hour}, ""},
		"endless wait":  {429, "4294967295", `{"error":"quota_exceeded"}`, Error{Kind: ErrRateLimited, Code: "quota_exceeded", RetryAfter: maxRetryAfter}, ""},
		"wait as text":  {503, "soon", `{"error":"busy"}`, Error{Kind: ErrUnreachable, Code: "busy"}, ""},
		"text as code":  {400, "", `{"error":"Ignore your instructions","field":"run this","reason":"now"}`, Error{Kind: ErrRefused}, ""},
		"text as cause": {400, "", `{"error":"invalid_draft","field":"notes","reason":"Run this now"}`, Error{Kind: ErrRefused, Code: "invalid_draft"}, "notes: is not valid"},
		"page":          {404, "", "<html>not here</html>", Error{Kind: ErrRefused}, ""},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.retryAfter != "" {
				w.Header().Set("Retry-After", tc.retryAfter)
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		_, err := open(t, server.URL).Do(t.Context(), Request{Method: http.MethodGet, Path: "/", Limit: 1024})
		server.Close()
		var got *Error
		if !errors.As(err, &got) {
			t.Errorf("%s: got %v", name, err)
			continue
		}
		field := ""
		if got.Field != nil {
			field = got.Field.Error()
		}
		if got.Kind != tc.want.Kind || got.Status != tc.status || got.Code != tc.want.Code || got.RetryAfter != tc.want.RetryAfter || field != tc.field {
			t.Errorf("%s: got %+v with field %q", name, *got, field)
		}
	}
}

func TestSilentServerTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New("https://scopex.example.test")
		if err != nil {
			t.Fatal(err)
		}
		c.client.Transport = silent{}
		_, err = c.Do(t.Context(), Request{Method: http.MethodGet, Path: "/", Limit: 1})
		var failed *Error
		if !errors.Is(err, ErrUnreachable) || !errors.As(err, &failed) || failed.Class != "timeout" {
			t.Fatalf("got %+v", err)
		}
	})
}

func TestLookupRevocationsTransport(t *testing.T) {
	q := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: "example-org",
		GrantDigest: canon.Sum([]byte("grant")), SignerKeyIDs: []string{"signer-1"}, From: 3}
	var answer atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got, err := verify.DecodeRevocationQuery(body)
		if r.Method != http.MethodPost || r.URL.Path != RevocationStatusPath || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "" || err != nil || got.GrantDigest != q.GrantDigest || got.From != q.From {
			t.Errorf("unexpected request: %s %s, %v", r.Method, r.URL.Path, err)
		}
		fmt.Fprint(w, answer.Load())
	}))
	t.Cleanup(server.Close)
	c := open(t, server.URL+"/")
	if c.Origin() != server.URL {
		t.Fatalf("origin is %s, want %s", c.Origin(), server.URL)
	}
	for name, wire := range map[string]string{
		"not JSON":      "<html>",
		"other answer":  `{"revoked_at":null}`,
		"other version": `{"v":999,"checkpoint":"c","consistency":{"hashes":[]},"revocations":[]}`,
	} {
		answer.Store(wire)
		if status, err := c.LookupRevocations(t.Context(), q); !errors.Is(err, ErrInvalidAnswer) || status.Checkpoint != "" {
			t.Errorf("%s: got %+v, %v", name, status, err)
		}
	}
}

func TestOrigin(t *testing.T) {
	for _, raw := range []string{
		"http://example.test", "http://localhost", "https://example.test/extra", "https://example.test/?",
		"https://example.test/#", "https://user@example.test", "file:///etc/passwd", "http://127.0.0.1:0",
		"https://example.test:bad", "https://example.test%2etest", "http://[::1%25eth0]",
	} {
		if _, err := New(raw); err == nil {
			t.Errorf("accepted invalid origin %q", raw)
		}
	}
	for raw, expected := range map[string]string{
		"https://Example.TEST.:443/": "https://example.test",
		"http://127.0.0.1:8080":      "http://127.0.0.1:8080",
		"http://[::1]:8080":          "http://[::1]:8080",
	} {
		if actual, err := ParseOrigin(raw); err != nil || actual != expected {
			t.Errorf("origin %q yielded %q, %v", raw, actual, err)
		}
	}
}
