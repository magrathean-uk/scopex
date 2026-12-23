package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	fakeClientID = "scopex-test-client"
	fakeOrigin   = "https://localhost"
)

type fakeCode struct {
	user, nonce, pkce string
}

type fakeIdentity struct {
	client string
	user   string
	domain string
	tenant string
	admin  bool
}

type fakeIdP struct {
	server *httptest.Server
	origin string
	key    *rsa.PrivateKey

	mu        sync.Mutex
	codes     map[string]fakeCode
	evidence  map[string]string
	exchanges int
	outage    int // status that the token endpoint answers instead of a token
}

func newFakeIdP(t *testing.T, origin string) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIdP{key: key, origin: origin, codes: make(map[string]fakeCode), evidence: make(map[string]string)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", idp.authorize)
	mux.HandleFunc("POST /token", idp.token)
	mux.HandleFunc("GET /jwks", idp.jwks)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *fakeIdP) config() oidc.Config {
	base := idp.server.URL
	return oidc.Config{Kind: "generic", ClientID: fakeClientID, Issuer: base,
		Authorization: base + "/authorize", Token: base + "/token", JWKS: base + "/jwks"}
}

func (idp *fakeIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	callback := idp.origin + "/v1/login/fake/callback"
	if q.Get("client_id") != fakeClientID || q.Get("redirect_uri") != callback ||
		q.Get("response_type") != "code" || !authz.ValidToken(q.Get("state")) ||
		!authz.ValidToken(q.Get("nonce")) || !authz.ValidToken(q.Get("code_challenge")) ||
		q.Get("code_challenge_method") != "S256" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	code := authz.Token()
	idp.mu.Lock()
	idp.codes[code] = fakeCode{q.Get("user"), q.Get("nonce"), q.Get("code_challenge")}
	idp.mu.Unlock()
	params := url.Values{"code": {code}, "state": {q.Get("state")}}
	w.Header().Set("Location", callback+"?"+params.Encode())
	w.WriteHeader(http.StatusFound)
}

func chooseIdentity(user string) fakeIdentity {
	identity := fakeIdentity{client: fakeClientID, user: user, domain: "one.example.test", tenant: "team-a", admin: true}
	switch user {
	case "member":
		identity.admin = false
	case "other":
		identity.domain, identity.tenant = "two.example.test", "team-b"
	case "impostor":
		identity.tenant = "team-b"
	case "branch":
		identity.domain = "branch.example.test"
	case "branch-foreign-domain":
		identity.domain = "two.example.test"
	case "alice-demoted":
		identity.user, identity.admin = "alice", false
	case "cloud-only":
		identity.domain, identity.tenant = "example.onmicrosoft.com", "team-c"
	case "consumer":
		identity.domain, identity.tenant = "gmail.com", "consumer"
	case "wrong-audience":
		identity.client = "untrusted-client"
	}
	return identity
}

func (idp *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	q := r.PostForm
	code := q.Get("code")
	idp.mu.Lock()
	idp.exchanges++
	flow, ok := idp.codes[code]
	delete(idp.codes, code)
	outage := idp.outage
	idp.mu.Unlock()
	if outage != 0 {
		writeJSON(w, outage, map[string]string{"error": "invalid_client"})
		return
	}
	verifier := q.Get("code_verifier")
	pkce := sha256.Sum256([]byte(verifier))
	if !ok || q.Get("grant_type") != "authorization_code" || q.Get("client_id") != fakeClientID ||
		q.Get("redirect_uri") != idp.origin+"/v1/login/fake/callback" || !authz.ValidToken(verifier) ||
		encodeURL(pkce[:]) != flow.pkce {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	account := chooseIdentity(flow.user)
	nonce := flow.nonce
	if flow.user == "wrong-nonce" {
		nonce = authz.Token()
	}
	issued := time.Now().UTC().Truncate(time.Second)
	head, _ := canon.Marshal(map[string]any{"alg": "RS256", "kid": "fixture", "typ": "JWT"})
	body, _ := canon.Marshal(map[string]any{
		"iss": idp.server.URL, "sub": account.user, "aud": account.client,
		"domain": account.domain, "email": account.user + "@" + account.domain,
		"email_verified": true, "tenant": account.tenant, "admin": account.admin,
		"iat": issued.Unix(), "exp": issued.Add(10 * time.Minute).Unix(), "nonce": nonce,
	})
	message := encodeURL(head) + "." + encodeURL(body)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, digest[:])
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	token := message + "." + encodeURL(signature)
	idp.mu.Lock()
	idp.evidence[account.user] = token
	idp.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"id_token": token, "access_token": "fixture-access-token", "token_type": "Bearer"})
}

func (idp *fakeIdP) jwks(w http.ResponseWriter, _ *http.Request) {
	key := idp.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "fixture",
		"n": encodeURL(key.N.Bytes()), "e": encodeURL(big.NewInt(int64(key.E)).Bytes()),
	}}})
}

// callback carries a user through the provider and returns the server's answer.
func (f *httpFixture) callback(user string) *httptest.ResponseRecorder {
	f.t.Helper()
	path, binder := f.startLogin(user)
	return f.call(http.MethodGet, path, nil, nil, binder)
}

func namedCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name && cookie.MaxAge > 0 {
			if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
				t.Fatalf("invalid cookie %s", name)
			}
			return cookie
		}
	}
	t.Fatalf("no cookie %s", name)
	return nil
}

type registrationView struct {
	OrgID     string      `json:"org_id"`
	Provider  string      `json:"provider"`
	Domains   []string    `json:"domains"`
	Admin     bool        `json:"idp_admin"`
	Records   []dnsRecord `json:"dns_records"`
	CSRF      string      `json:"csrf_token"`
	ExpiresAt time.Time   `json:"expires_at"`
}

// holdRegistration signs in as the first person of an organisation.
func (f *httpFixture) holdRegistration(user string) (*http.Cookie, registrationView) {
	f.t.Helper()
	w := f.callback(user)
	expect(f.t, w, http.StatusSeeOther)
	if next := w.Header().Get("Location"); next != "/login/register" {
		f.t.Fatalf("the first sign-in leads to %s", next)
	}
	cookie := namedCookie(f.t, w, registrationCookie)
	return cookie, decodeValue[registrationView](f.t,
		expect(f.t, f.call(http.MethodGet, "/v1/login/registration", nil, nil, cookie), http.StatusOK))
}

func (f *httpFixture) confirmRegistration(cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.call(http.MethodPost, "/v1/login/registration", nil,
		map[string]string{"X-CSRF-Token": csrf, "Origin": fakeOrigin}, cookie)
}

// signInAs signs a user in. If the organisation is new, an administrator
// registers it first.
func (f *httpFixture) signInAs(user string) cookieHeader {
	f.t.Helper()
	w := f.callback(user)
	expect(f.t, w, http.StatusSeeOther)
	if w.Header().Get("Location") == "/login/register" {
		if !chooseIdentity(user).admin {
			f.signInAs("alice")
			return f.signInAs(user)
		}
		cookie := namedCookie(f.t, w, registrationCookie)
		held := decodeValue[registrationView](f.t,
			expect(f.t, f.call(http.MethodGet, "/v1/login/registration", nil, nil, cookie), http.StatusOK))
		w = f.confirmRegistration(cookie, held.CSRF)
		expect(f.t, w, http.StatusNoContent)
	}
	cookie := namedCookie(f.t, w, sessionCookie)
	details := decodeValue[map[string]jsontext.Value](f.t,
		expect(f.t, f.call(http.MethodGet, "/v1/session", nil, nil, cookie), http.StatusOK))
	return cookieHeader{cookie, decodeValue[string](f.t, details["csrf_token"]), decodeValue[string](f.t, details["org_id"])}
}

type signupChallenge struct {
	Nonce     []byte    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
	Origin    string    `json:"origin"`
}

func (c signupChallenge) answer(name string, private ed25519.PrivateKey) signupRequest {
	public := private.Public().(ed25519.PublicKey)
	return signupRequest{Name: name, PublicKey: public, Nonce: c.Nonce,
		Signature: ed25519.Sign(private, sig.SignUpMessage(c.Origin, c.Nonce, public))}
}

func (f *httpFixture) signupChallenge() signupChallenge {
	f.t.Helper()
	return decodeValue[signupChallenge](f.t, expect(f.t, f.call(http.MethodGet, "/v1/testers/nonce", nil, nil, nil), http.StatusOK))
}

// signUpWith creates a tester account for the holder of a private key.
func (f *httpFixture) signUpWith(name string, private ed25519.PrivateKey) testerHeader {
	f.t.Helper()
	return decodeValue[testerHeader](f.t, expect(f.t, f.call(http.MethodPost, "/v1/testers",
		f.signupChallenge().answer(name, private), nil, nil), http.StatusCreated))
}

// TestCurlFixture exposes only synthetic localhost endpoints and offline signing
// helpers to scripts/e2e-server.sh. The main server test suite skips it.
func TestCurlFixture(t *testing.T) {
	switch os.Getenv("SCOPEX_FIXTURE_ACTION") {
	case "serve":
		idp := newFakeIdP(t, "http://localhost")
		writeFixture(t, idp.config())
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
	case "calendar":
		// A loopback OpenTimestamps calendar whose proofs stay pending.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		base := "http://" + listener.Addr().String()
		go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/digest" {
				http.NotFound(w, r)
				return
			}
			w.Write(calendarPending(base))
		}))
		writeFixture(t, map[string]string{"url": base})
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
	case "revoke":
		private := fixtureKey(t)
		var options signOptionsResponse
		readFixture(t, &options)
		envelope, err := sig.Sign(os.Getenv("SCOPEX_FIXTURE_KEY_ID"), private, sig.PurposeRevocation, options.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		writeFixture(t, signingRequest{Signature: envelope, Ceremony: options.CeremonyID})
	case "tester-proof":
		private := fixtureKey(t)
		var data struct {
			Nonce     []byte    `json:"nonce"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		readFixture(t, &data)
		if len(data.Nonce) != len(verify.TesterNonce{}) {
			t.Fatal("fixture nonce size")
		}
		body, err := os.ReadFile(os.Getenv("SCOPEX_FIXTURE_GRANT"))
		if err != nil {
			t.Fatal(err)
		}
		proof := ed25519.Sign(private, verify.TesterMessage(verify.TesterNonce(data.Nonce),
			os.Getenv("SCOPEX_FIXTURE_AUDIENCE"), canon.Sum(body), os.Getenv("SCOPEX_FIXTURE_TARGET")))
		writeFixture(t, testerResponse{Nonce: data.Nonce, Signature: proof})
	case "tester-signup":
		private := fixtureKey(t)
		var challenge signupChallenge
		readFixture(t, &challenge)
		writeFixture(t, challenge.answer("Synthetic Tester", private))
	default:
		t.Skip("only used by scripts/e2e-server.sh")
	}
}

func fixtureKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("SCOPEX_FIXTURE_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		t.Fatal("invalid synthetic key")
	}
	return ed25519.PrivateKey(key)
}

func readFixture(t *testing.T, dst any) {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("SCOPEX_FIXTURE_INPUT"))
	if err != nil || canon.Decode(raw, dst) != nil {
		t.Fatal("invalid fixture input")
	}
}

func writeFixture(t *testing.T, value any) {
	t.Helper()
	raw, err := canon.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("SCOPEX_FIXTURE_OUTPUT"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
