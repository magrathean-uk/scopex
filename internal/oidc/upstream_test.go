package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// upstream answers in place of the providers, so that the built-in endpoints
// and clients run without a network.
type upstream func(*http.Request) (*http.Response, error)

func (fn upstream) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://other.example/"}},
		Body: io.NopCloser(strings.NewReader(body))}
}

func jsonText(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func builtIn(t *testing.T, cfg Config, transport upstream) *Provider {
	t.Helper()
	cfg.ClientID, cfg.ClientSecret = "scopex", "synthetic-secret"
	p, err := New(cfg, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.http.Transport = transport
	return p
}

func failedAt(err error, kind Kind, step string, status int) bool {
	var got *Error
	return errors.Is(err, ErrIdentity) && errors.As(err, &got) && *got == Error{kind, step, status}
}

func TestGoogleDirectoryAnswers(t *testing.T) {
	const good = `{"id":"123","primaryEmail":"Admin@work.example","isAdmin":true,"suspended":false}`
	for _, test := range []struct {
		name   string
		status int
		body   string
		admin  bool
		failed bool
	}{
		{"administrator", 200, good, true, false},
		{"member", 200, `{"id":"123","primaryEmail":"admin@work.example","isAdmin":false}`, false, false},
		{"suspended", 200, strings.Replace(good, `"suspended":false`, `"suspended":true`, 1), false, false},
		{"another user", 200, strings.Replace(good, `"123"`, `"124"`, 1), false, false},
		{"another address", 200, strings.Replace(good, "Admin@", "other@", 1), false, false},
		{"not permitted", 403, `{"error":{"code":403,"errors":[{"domain":"global","reason":"forbidden"}]}}`, false, false},
		{"not permitted, no detail", 403, "", false, false},
		{"unknown user", 404, "", false, false},
		{"quota used up", 403, `{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"userRateLimitExceeded"}]}}`, false, true},
		{"token refused", 401, "", false, true},
		{"rate limited", 429, "", false, true},
		{"server error", 500, good, false, true},
		{"redirect", 302, good, false, true},
		{"not JSON", 200, "<html>", false, true},
		{"too long", 200, good + strings.Repeat(" ", 512<<10), false, true},
		{"no answer", 0, "", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			p := builtIn(t, Config{Kind: "google", GoogleAdmin: true}, func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.String() != "https://admin.googleapis.com/admin/directory/v1/users/123"+
					"?fields=id%2CprimaryEmail%2CisAdmin%2Csuspended&viewType=admin_view" ||
					r.Header.Get("Authorization") != "Bearer access" {
					t.Errorf("wrong request: %s %s", r.Method, r.URL)
				}
				if test.status == 0 {
					return nil, errors.New("connection refused")
				}
				return answer(test.status, test.body), nil
			})
			admin, err := p.google.IsAdministrator(t.Context(), "access", "123", "admin@work.example")
			if admin != test.admin || (err != nil) != test.failed || calls != 1 {
				t.Fatalf("administrator %v, error %v, %d calls", admin, err, calls)
			}
			if test.failed && !failedAt(err, Unavailable, "directory", test.status) {
				t.Fatalf("wrong cause: %v", err)
			}
		})
	}
}

const (
	testTenant = "c174c291-c65e-45c3-8a0d-4d05049bca0c"
	testObject = "7ded40bb-a4c9-498d-8e4b-45766733c935"
	graphURL   = "https://graph.microsoft.com/v1.0/organization/" + testTenant + "?$select=id,verifiedDomains"
	graphReply = `{"id":"` + testTenant + `","verifiedDomains":[{"name":"business.example"},{"name":"students.example"}]}`
)

func TestGraphAnswers(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		body      string
		available bool
		failed    bool
	}{
		{"domains", 200, graphReply, true, false},
		{"another tenant", 200, strings.Replace(graphReply, testTenant, testObject, 1), false, true},
		{"no domain list", 200, `{"id":"` + testTenant + `"}`, false, true},
		{"not signed in", 401, "", false, false},
		{"not permitted", 403, "", false, false},
		{"not found", 404, "", false, false},
		{"rate limited", 429, "", false, true},
		{"server error", 500, graphReply, false, true},
		{"redirect", 302, graphReply, false, true},
		{"too long", 200, graphReply + strings.Repeat(" ", 512<<10), false, true},
		{"no answer", 0, "", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			p := builtIn(t, Config{Kind: "entra"}, func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.String() != graphURL || r.Header.Get("Authorization") != "Bearer access" {
					t.Errorf("wrong request: %s %s", r.Method, r.URL)
				}
				if test.status == 0 {
					return nil, errors.New("connection refused")
				}
				return answer(test.status, test.body), nil
			})
			domains, available, err := p.entra.VerifiedDomains(t.Context(), "access", testTenant)
			if available != test.available || (err != nil) != test.failed || calls != 1 ||
				(available && !slices.Equal(domains, []string{"business.example", "students.example"})) {
				t.Fatalf("domains %q, available %v, error %v, %d calls", domains, available, err, calls)
			}
			if test.failed && !failedAt(err, Unavailable, "verified_domains", test.status) {
				t.Fatalf("wrong cause: %v", err)
			}
		})
	}
}

func TestCompleteAtBuiltInProviders(t *testing.T) {
	key := rsaFixture(t)
	now := time.Now()
	for _, test := range []struct {
		name          string
		cfg           Config
		token, jwks   string
		directory     string
		directoryBody string
		claims        map[string]any
		want          Identity
	}{
		{
			name: "google", cfg: Config{Kind: "google", GoogleAdmin: true},
			token: "https://oauth2.googleapis.com/token", jwks: "https://www.googleapis.com/oauth2/v3/certs",
			directory: "https://admin.googleapis.com/admin/directory/v1/users/123" +
				"?fields=id%2CprimaryEmail%2CisAdmin%2Csuspended&viewType=admin_view",
			directoryBody: `{"id":"123","primaryEmail":"admin@work.example","isAdmin":true}`,
			claims: map[string]any{"iss": "https://accounts.google.com", "sub": "123", "hd": "work.example",
				"email": "admin@work.example", "email_verified": true},
			want: Identity{Issuer: "https://accounts.google.com", Subject: "123", Tenant: "work.example",
				Domain: "work.example", Domains: []string{"work.example"}, Admin: true},
		},
		{
			name: "entra", cfg: Config{Kind: "entra", EntraGraph: true},
			token:     "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
			jwks:      "https://login.microsoftonline.com/organizations/discovery/v2.0/keys",
			directory: graphURL, directoryBody: graphReply,
			claims: map[string]any{"iss": "https://login.microsoftonline.com/" + testTenant + "/v2.0", "sub": "pairwise",
				"tid": testTenant, "oid": testObject, "preferred_username": "a@students.example", "wids": []string{globalAdmin}},
			want: Identity{Issuer: "https://login.microsoftonline.com/" + testTenant + "/v2.0", Subject: testObject,
				Tenant: testTenant, Domain: "students.example", Domains: []string{"students.example", "business.example"}, Admin: true},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.claims["aud"], test.claims["nonce"] = "scopex", "nonce"
			test.claims["iat"], test.claims["exp"] = now.Add(-time.Second).Unix(), now.Add(time.Hour).Unix()
			token := jwtString(t, key, `{"alg":"RS256","kid":"k","typ":"JWT"}`, test.claims)
			p := builtIn(t, test.cfg, func(r *http.Request) (*http.Response, error) {
				switch r.Method + " " + r.URL.String() {
				case "POST " + test.token:
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					want := url.Values{"grant_type": {"authorization_code"}, "code": {"code"}, "code_verifier": {"verifier"},
						"redirect_uri": {"https://scopex.example.test/callback"}, "client_id": {"scopex"}, "client_secret": {"synthetic-secret"}}
					if r.PostForm.Encode() != want.Encode() {
						t.Error("wrong token request")
					}
					return answer(200, jsonText(t, map[string]string{"id_token": token, "access_token": "access", "token_type": "Bearer"})), nil
				case "GET " + test.jwks:
					return answer(200, jsonText(t, map[string]any{"keys": []any{jwkFixture(key, "k", entraIssuer)}})), nil
				case "GET " + test.directory:
					if r.Header.Get("Authorization") != "Bearer access" {
						t.Error("wrong bearer token")
					}
					return answer(200, test.directoryBody), nil
				}
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				return answer(404, ""), nil
			})
			got, err := p.Complete(t.Context(), "https://scopex.example.test/callback", "code", "nonce", "verifier")
			if err != nil {
				t.Fatal(err)
			}
			if got.Issuer != test.want.Issuer || got.Subject != test.want.Subject || got.Tenant != test.want.Tenant ||
				got.Domain != test.want.Domain || !slices.Equal(got.Domains, test.want.Domains) ||
				got.Admin != test.want.Admin || string(got.Evidence) != token {
				t.Fatalf("identity differs: %+v", got)
			}
		})
	}
}

// Each cause of a failed sign-in is told apart, and none of them quotes what
// the provider or the browser sent.
func TestSignInFailureCauses(t *testing.T) {
	key := rsaFixture(t)
	now := time.Now()
	const secret = "synthetic-private-value"
	good := func(change map[string]any) string {
		claims := map[string]any{"iss": "https://accounts.google.com", "aud": "scopex", "sub": "123", "nonce": "nonce",
			"iat": now.Add(-time.Second).Unix(), "exp": now.Add(time.Hour).Unix(),
			"hd": "work.example", "email": secret + "@work.example", "email_verified": true}
		for name, value := range change {
			claims[name] = value
		}
		token := jwtString(t, key, `{"alg":"RS256","kid":"k"}`, claims)
		return jsonText(t, map[string]string{"id_token": token, "access_token": secret, "token_type": "Bearer"})
	}
	for _, test := range []struct {
		name       string
		status     int
		body       string
		jwksStatus int
		keyID      string
		want       Error
	}{
		{"provider unreachable", 0, "", 200, "k", Error{Unavailable, "token_exchange", 0}},
		{"provider down", 503, secret, 200, "k", Error{Unavailable, "token_exchange", 503}},
		{"provider rate limit", 429, secret, 200, "k", Error{Unavailable, "token_exchange", 429}},
		{"unusable answer", 200, secret, 200, "k", Error{Unavailable, "token_exchange", 200}},
		{"wrong client secret", 401, `{"error":"invalid_client","error_description":"` + secret + `"}`, 200, "k",
			Error{ClientRejected, "token_exchange", 401}},
		{"stale code", 400, `{"error":"invalid_grant"}`, 200, "k", Error{TokenInvalid, "authorization_code", 400}},
		{"no ID token", 200, "{}", 200, "k", Error{TokenInvalid, "token_format", 0}},
		{"key document down", 200, good(nil), 500, "k", Error{Unavailable, "jwks", 500}},
		{"unknown key", 200, good(nil), 200, "other", Error{TokenInvalid, "signature", 0}},
		{"another audience", 200, good(map[string]any{"aud": secret}), 200, "k", Error{TokenInvalid, "audience", 0}},
		{"slow server clock", 200, good(map[string]any{"iat": now.Add(5 * time.Minute).Unix()}), 200, "k", Error{TokenInvalid, "clock", 0}},
		{"another login", 200, good(map[string]any{"nonce": secret}), 200, "k", Error{TokenInvalid, "nonce", 0}},
		{"no organisation", 200, good(map[string]any{"hd": nil}), 200, "k", Error{AccountNotEligible, "domain", 0}},
		{"unverified email", 200, good(map[string]any{"email_verified": false}), 200, "k", Error{AccountNotEligible, "email", 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := builtIn(t, Config{Kind: "google"}, func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return answer(test.jwksStatus, jsonText(t, map[string]any{"keys": []any{jwkFixture(key, test.keyID, "")}})), nil
				}
				if test.status == 0 {
					return nil, errors.New(secret)
				}
				return answer(test.status, test.body), nil
			})
			_, err := p.Complete(t.Context(), "https://scopex.example.test/callback", "code", "nonce", "verifier")
			if !failedAt(err, test.want.Kind, test.want.Step, test.want.Status) {
				t.Fatalf("cause %v, want %v", err, &test.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the error quotes private data")
			}
		})
	}
}

// One load serves everybody who waits, and the person who started it can leave.
func TestKeyLoadOutlivesItsRequest(t *testing.T) {
	document := jsonText(t, map[string]any{"keys": []any{jwkFixture(rsaFixture(t), "k", "")}})
	started, release := make(chan struct{}), make(chan struct{})
	var loads atomic.Int32
	c := &keyCache{uri: "https://keys.example/", client: &http.Client{Transport: upstream(func(r *http.Request) (*http.Response, error) {
		if loads.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return answer(200, document), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}}
	now := time.Now()
	ctx, leave := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() {
		_, err := c.forID(ctx, "k", now, false)
		first <- err
	}()
	<-started
	others := make(chan bool, 4)
	for range cap(others) {
		go func() {
			keys, err := c.forID(t.Context(), "k", now, false)
			others <- err == nil && len(keys) == 1
		}()
	}
	leave()
	if err := <-first; !failedAt(err, Unavailable, "jwks", 0) {
		t.Fatalf("the cancelled request ended with %v", err)
	}
	close(release)
	for range cap(others) {
		if !<-others {
			t.Fatal("a cancelled request failed another sign-in")
		}
	}
	if loads.Load() != 1 {
		t.Fatalf("%d loads, want 1", loads.Load())
	}
}

func TestKeyCacheDuringAnOutage(t *testing.T) {
	first, second := rsaFixture(t), rsaFixture(t)
	served, status := []any{jwkFixture(first, "first", "")}, 200
	c := &keyCache{uri: "https://keys.example/", client: &http.Client{Transport: upstream(func(*http.Request) (*http.Response, error) {
		return answer(status, jsonText(t, map[string]any{"keys": served})), nil
	})}}
	start := time.Now()
	check := func(step, id string, after time.Duration, rotate, found, failed bool) {
		t.Helper()
		keys, err := c.forID(t.Context(), id, start.Add(after), rotate)
		if (len(keys) == 1) != found || (err != nil) != failed {
			t.Fatalf("%s: %d keys, error %v", step, len(keys), err)
		}
	}
	check("first load", "first", 0, false, true, false)

	served, status = []any{jwkFixture(first, "first", ""), jwkFixture(second, "second", "")}, 503
	check("failed rotation", "second", time.Minute, true, false, true)
	check("back-off", "second", time.Minute+500*time.Millisecond, true, false, true)
	status = 200
	check("rotation soon after", "second", time.Minute+time.Second, true, true, false)

	status = 503
	loaded := time.Minute + time.Second
	check("cached", "first", loaded+jwksTTL-time.Second, false, true, false)
	check("expired", "first", loaded+jwksTTL, false, true, false)
	check("expired, back-off", "first", loaded+jwksTTL+time.Millisecond, false, true, false)
	check("last moment", "first", loaded+jwksTTL+jwksGrace-time.Second, false, true, false)
	check("after the grace period", "first", loaded+jwksTTL+jwksGrace, false, false, true)
	status = 200
	check("recovered", "first", loaded+jwksTTL+jwksGrace+time.Second, false, true, false)
}
