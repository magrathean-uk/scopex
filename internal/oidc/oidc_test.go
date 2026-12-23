package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func jwtString(t *testing.T, key *rsa.PrivateKey, header string, values map[string]any) string {
	t.Helper()
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	return jwtRaw(t, key, header, string(data))
}

func jwtRaw(t *testing.T, key *rsa.PrivateKey, header, claims string) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	message := encode([]byte(header)) + "." + encode([]byte(claims))
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + encode(signature)
}

func rsaFixture(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jwkFixture(key *rsa.PrivateKey, id, issuer string) map[string]string {
	encode := base64.RawURLEncoding.EncodeToString
	return map[string]string{
		"kid": id, "kty": "RSA", "use": "sig", "n": encode(key.N.Bytes()),
		"e": encode(big.NewInt(int64(key.E)).Bytes()), "issuer": issuer,
	}
}

func TestIDTokenValidationAndJWKSRotation(t *testing.T) {
	first, second := rsaFixture(t), rsaFixture(t)
	var mu sync.Mutex
	keys := []map[string]string{jwkFixture(first, "first", "")}
	fetches := 0
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" || r.Method != http.MethodGet {
			t.Error("unexpected upstream HTTP request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fetches++
		json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer fixture.Close()
	p, err := New(Config{
		Kind: "generic", ClientID: "scopex", Issuer: fixture.URL, Authorization: fixture.URL + "/authorize",
		Token: fixture.URL + "/token", JWKS: fixture.URL + "/jwks",
	}, true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	const nonce, code, access = "test-nonce", "test-code", "delegated"
	base := map[string]any{
		"iss": fixture.URL, "aud": "scopex", "sub": "account",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": nonce,
	}
	header := `{"alg":"RS256","kid":"first","typ":"JWT"}`
	jwt := jwtString(t, first, header, base)
	check := func(raw string, at time.Time, good bool) {
		t.Helper()
		if _, err := p.validate(t.Context(), raw, nonce, code, access, at); (err == nil) != good {
			t.Fatalf("token acceptance = %v, want %v", err == nil, good)
		}
	}
	check(jwt, now, true)
	check(jwt, now, true)
	mu.Lock()
	if fetches != 1 {
		t.Errorf("expected one cached fetch, got %d", fetches)
	}
	mu.Unlock()

	for _, mutate := range []struct {
		name, field string
		value       any
	}{
		{"wrong issuer", "iss", fixture.URL + "/other"},
		{"audience mismatch", "aud", "other"},
		{"extra audience", "aud", []string{"scopex", "other"}},
		{"wrong authorised party", "azp", "other"},
		{"wrong nonce", "nonce", "old"},
		{"expired", "exp", now.Unix()},
		{"future issued at", "iat", now.Add(2 * time.Minute).Unix()},
		{"future not before", "nbf", now.Add(2 * time.Minute).Unix()},
		{"missing subject", "sub", ""},
		{"array subject", "sub", []string{"subject"}},
		{"invalid hash", "at_hash", "bad"},
		{"invalid code hash", "c_hash", "bad"},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			values := maps.Clone(base)
			values[mutate.field] = mutate.value
			check(jwtString(t, first, header, values), now, false)
		})
	}
	check(jwtString(t, first, `{"alg":"HS256","kid":"first"}`, base), now, false)
	check(jwtString(t, first, `{"alg":"none","kid":"first"}`, base), now, false)
	check(jwtString(t, first, `{"alg":"RS256","kid":"first","crit":[]}`, base), now, false)
	check(jwtString(t, first, `{"alg":"RS256","alg":"RS256","kid":"first"}`, base), now, false)
	body, _ := json.Marshal(base)
	check(jwtRaw(t, first, header, `{"aud":"scopex",`+string(body[1:])), now, false)
	check(jwtString(t, second, header, base), now, false)

	mu.Lock()
	keys = []map[string]string{jwkFixture(second, "rotated", "")}
	before := fetches
	mu.Unlock()
	rotated := jwtString(t, second, `{"alg":"RS256","kid":"rotated"}`, base)
	check(rotated, now.Add(rotationInterval+time.Second), true)
	mu.Lock()
	if fetches != before+1 {
		t.Errorf("rotation fetches = %d, want %d", fetches, before+1)
	}
	mu.Unlock()
	check(jwt, now.Add(rotationInterval+time.Second), false)

	// A matching key ID still needs a signature and a matching key issuer.
	entra := &Provider{
		config: Config{Kind: "entra", Issuer: entraIssuer, ClientID: "scopex"},
		keys:   &keyCache{uri: fixture.URL + "/jwks", client: fixture.Client()},
	}
	tenant := "c174c291-c65e-45c3-8a0d-4d05049bca0c"
	issuer := strings.ReplaceAll(entraIssuer, "{tenantid}", tenant)
	values := maps.Clone(base)
	values["tid"], values["iss"] = tenant, issuer
	token := jwtString(t, second, `{"alg":"RS256","kid":"rotated"}`, values)
	mu.Lock()
	keys = []map[string]string{jwkFixture(second, "rotated", strings.ReplaceAll(entraIssuer, "{tenantid}", personalTenant))}
	mu.Unlock()
	if _, err := entra.validate(t.Context(), token, nonce, code, access, now); err == nil {
		t.Fatal("accepted key from another Entra issuer")
	}
	mu.Lock()
	keys = []map[string]string{jwkFixture(second, "rotated", entraIssuer)}
	mu.Unlock()
	if _, err := entra.validate(t.Context(), token, nonce, code, access, now.Add(jwksTTL)); err != nil {
		t.Fatal("tenant-independent key should validate for this issuer")
	}
	values["iss"] = strings.ReplaceAll(entraIssuer, "{tenantid}", personalTenant)
	values["tid"] = personalTenant
	if _, err := entra.validate(t.Context(), jwtString(t, second, `{"alg":"RS256","kid":"rotated"}`, values),
		nonce, code, access, now.Add(jwksTTL)); err == nil {
		t.Fatal("accepted personal Microsoft tenant")
	}
}

type adminCheck func(context.Context, string, string, string) (bool, error)

func (fn adminCheck) IsAdministrator(ctx context.Context, token, subject, email string) (bool, error) {
	return fn(ctx, token, subject, email)
}

type graphCheck func(context.Context, string, string) ([]string, bool, error)

func (fn graphCheck) VerifiedDomains(ctx context.Context, token, tenant string) ([]string, bool, error) {
	return fn(ctx, token, tenant)
}

func toClaims(t *testing.T, values map[string]any) claims {
	t.Helper()
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	fields, ok := object(data)
	if !ok {
		t.Fatal("could not build test claims")
	}
	return fields
}

func TestGoogleWorkspaceAssurance(t *testing.T) {
	checked := false
	p := Provider{config: Config{Kind: "google", Issuer: "https://accounts.google.com"}, google: adminCheck(
		func(_ context.Context, access, sub, email string) (bool, error) {
			checked = true
			return access == "access" && sub == "123" && email == "admin@work.example", nil
		})}
	verified := map[string]any{"sub": "123", "iss": "accounts.google.com", "hd": "work.example", "email": "admin@work.example", "email_verified": true}
	got, err := p.organisation(t.Context(), toClaims(t, verified), "access", "")
	if err != nil || got.Domain != "work.example" || got.Issuer != "https://accounts.google.com" || !got.Admin || !checked {
		t.Fatalf("workspace admin rejected (%v)", err)
	}
	p.google = adminCheck(func(context.Context, string, string, string) (bool, error) {
		return false, context.DeadlineExceeded
	})
	if _, err := p.organisation(t.Context(), toClaims(t, verified), "access", ""); !failedAt(err, Unavailable, "directory", 0) {
		t.Fatalf("a failed administrator lookup gave %v", err)
	}
	if got, err := p.organisation(t.Context(), toClaims(t, verified), "", ""); err != nil || got.Admin {
		t.Fatal("admin assurance without an attestation")
	}
	for key, value := range map[string]any{"email_verified": false, "hd": "gmail.com", "email": "a@gmail.com"} {
		bad := maps.Clone(verified)
		bad[key] = value
		if _, err := p.organisation(t.Context(), toClaims(t, bad), "", ""); err == nil {
			t.Fatalf("accepted invalid Google %s", key)
		}
	}
	delete(verified, "hd")
	if _, err := p.organisation(t.Context(), toClaims(t, verified), "", ""); err == nil {
		t.Fatal("verified email alone authorised the domain")
	}
}

func TestEntraDomainAndAssurance(t *testing.T) {
	const tenant = "c174c291-c65e-45c3-8a0d-4d05049bca0c"
	const oid = "7ded40bb-a4c9-498d-8e4b-45766733c935"
	issuer := strings.ReplaceAll(entraIssuer, "{tenantid}", tenant)
	values := map[string]any{
		"tid": tenant, "oid": oid, "iss": issuer,
		"upn": "a@business.example", "email": "a@business.example",
		"xms_edov": "1", "wids": []string{securityAdmin},
	}
	p := Provider{config: Config{Kind: "entra", EntraGraph: true}}
	check := func(fields map[string]any, access string, admin, ok bool) {
		t.Helper()
		id, err := p.organisation(t.Context(), toClaims(t, fields), access, "")
		if (err == nil) != ok || (ok && (id.Admin != admin || id.Domain != "business.example" || id.Subject != oid)) {
			t.Fatalf("unexpected verified domain, assurance or result: %v", err)
		}
	}
	check(values, "", true, true)
	unverified := maps.Clone(values)
	delete(unverified, "xms_edov")
	unverified["wids"] = []string{"some-tenant-role"}
	check(unverified, "", false, false)
	conflicting := maps.Clone(values)
	conflicting["email"] = "a@different.example"
	check(conflicting, "", false, false)
	guest := maps.Clone(values)
	guest["acct"] = "1"
	check(guest, "", false, false)
	external := maps.Clone(values)
	external["idp"] = "live.com"
	check(external, "", false, false)

	p.entra = graphCheck(func(_ context.Context, access, tid string) ([]string, bool, error) {
		if access != "access" || tid != tenant {
			t.Fatal("Graph request used a different identity")
		}
		return []string{"business.example"}, true, nil
	})
	check(unverified, "access", false, true)
	p.entra = graphCheck(func(context.Context, string, string) ([]string, bool, error) {
		return nil, false, nil
	})
	check(values, "limited-scope", true, true)
	p.entra = graphCheck(func(context.Context, string, string) ([]string, bool, error) {
		return []string{"other.example"}, true, nil
	})
	check(values, "access", false, false)

	// Every domain that Graph lists is reported, except those that no
	// organisation can register.
	listed := []string{"Students.example", "business.example", "tenant.onmicrosoft.com",
		"tenant.mail.onmicrosoft.com", "outlook.com", "students.example", "not a domain"}
	p.entra = graphCheck(func(context.Context, string, string) ([]string, bool, error) { return listed, true, nil })
	domains := func(user, access string, want ...string) {
		t.Helper()
		fields := maps.Clone(values)
		fields["upn"], fields["email"] = user, user
		id, err := p.organisation(t.Context(), toClaims(t, fields), access, "")
		if err != nil || !slices.Equal(id.Domains, want) || !strings.HasSuffix(user, "@"+id.Domain) {
			t.Fatalf("%s: domain %q, domains %q, error %v", user, id.Domain, id.Domains, err)
		}
	}
	domains("a@business.example", "access", "business.example", "students.example")
	domains("a@students.example", "access", "students.example", "business.example")
	domains("a@tenant.onmicrosoft.com", "access", "students.example", "business.example")
	domains("a@business.example", "", "business.example")
	domains("a@tenant.onmicrosoft.com", "")
	listed = nil
	for i := range 2 * maxDomains {
		listed = append(listed, fmt.Sprintf("d%d.example", i))
	}
	listed = append(listed, "business.example")
	id, err := p.organisation(t.Context(), toClaims(t, values), "access", "")
	if err != nil || len(id.Domains) != maxDomains || id.Domains[0] != "business.example" {
		t.Fatalf("%d domains, error %v", len(id.Domains), err)
	}
}

// A guest's token can carry a verified address in a domain of another tenant.
// The address alone must not name the organisation.
func TestEntraDomainBelongsToTheTenant(t *testing.T) {
	for _, test := range []struct {
		name, upn string
		listed    []string // the domains that Graph lists for the tenant, nil if it was not asked
		ok        bool
	}{
		{name: "no UPN, no list"},
		{name: "no UPN, domain of another tenant", listed: []string{"tenant.example"}},
		{name: "no UPN, domain listed", listed: []string{"business.example"}, ok: true},
		{name: "UPN of a guest", upn: "a_business.example#EXT#@tenant.example"},
		{name: "UPN of a guest without the hash", upn: "a_business.example_EXT_@tenant.example"},
		{name: "UPN in the domain", upn: "a@business.example", ok: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := map[string]any{"iss": strings.ReplaceAll(entraIssuer, "{tenantid}", testTenant), "tid": testTenant, "oid": testObject,
				"preferred_username": "a@business.example", "email": "a@business.example", "xms_edov": true}
			if test.upn != "" {
				values["upn"] = test.upn
			}
			p := Provider{config: Config{Kind: "entra", EntraGraph: true}, entra: graphCheck(
				func(context.Context, string, string) ([]string, bool, error) {
					return test.listed, test.listed != nil, nil
				})}
			id, err := p.organisation(t.Context(), toClaims(t, values), "access", "")
			if test.ok && (err != nil || id.Domain != "business.example") {
				t.Fatalf("domain %q, error %v", id.Domain, err)
			}
			if !test.ok && !failedAt(err, AccountNotEligible, "domain_verification", 0) && !failedAt(err, AccountNotEligible, "guest_account", 0) {
				t.Fatalf("domain %q, error %v, want a refusal", id.Domain, err)
			}
		})
	}
}

func TestAuthorizationURLForEachProvider(t *testing.T) {
	const local = "http://127.0.0.1:9"
	for _, test := range []struct {
		name  string
		cfg   Config
		scope string
	}{
		{"google", Config{Kind: "google", ClientSecret: "synthetic"}, "openid email"},
		{"google with directory check", Config{Kind: "google", ClientSecret: "synthetic", GoogleAdmin: true}, "openid email " + googleScope},
		{"entra", Config{Kind: "entra", ClientSecret: "synthetic"}, "openid email profile"},
		{"entra with graph", Config{Kind: "entra", ClientSecret: "synthetic", EntraGraph: true}, "openid email profile " + entraScope},
		{"generic", Config{Kind: "generic", Issuer: local, Authorization: local + "/authorize", Token: local + "/token", JWKS: local + "/jwks"}, "openid email profile"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.cfg.ClientID = "scopex"
			p, err := New(test.cfg, true, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			link, err := url.Parse(p.AuthorizationURL("https://localhost/callback", "state", "nonce", "verifier"))
			if err != nil {
				t.Fatal(err)
			}
			q := link.Query()
			if q.Get("scope") != test.scope || q.Get("prompt") != "select_account" {
				t.Fatalf("scope %q, prompt %q", q.Get("scope"), q.Get("prompt"))
			}
		})
	}
}
