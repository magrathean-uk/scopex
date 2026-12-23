package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

type httpFixture struct {
	t      *testing.T
	app    *Server
	config Config
	opts   Options
	idp    *fakeIdP
	logs   *logBuffer
}

// logBuffer can be read while the background work of a server writes to it.
type logBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *logBuffer) Write(line []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(line)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

func (b *logBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data.Reset()
}

// eventually waits for the background work of a server.
func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

func newServer(t *testing.T, update func(*Config), opts Options) *httpFixture {
	t.Helper()
	idp := newFakeIdP(t, fakeOrigin)
	dir := t.TempDir()
	key, _, err := tlog.GenerateKey("scopex-test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "note.key")
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Listen: "127.0.0.1:0", PublicOrigin: fakeOrigin, Database: filepath.Join(dir, "scopex.sqlite"),
		LogOrigin: "scopex-test", LogKeyFile: keyPath, AllowTestOIDC: true, MaxRequestBytes: 2 << 20,
		IPPerMinute: 500, AccountPerMinute: 500, Providers: map[string]oidc.Config{"fake": idp.config()},
	}
	if update != nil {
		update(&cfg)
	}
	logs := &logBuffer{}
	opts.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	if opts.Resolver == nil {
		opts.Resolver = fakeResolver{} // No test asks the real DNS.
	}
	first := cfg
	first.InitLog = true
	app, err := New(t.Context(), first, opts)
	if err != nil {
		t.Fatal(err)
	}
	f := &httpFixture{t: t, app: app, idp: idp, config: cfg, opts: opts, logs: logs}
	t.Cleanup(func() {
		if f.app != nil {
			if err := f.app.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	// Tests change the stored log, so the audit of the start has to be over.
	eventually(t, "the audit of a new log", func() bool {
		return strings.Contains(logs.String(), "the stored log matches its signed head")
	})
	return f
}

type cookieHeader struct {
	cookie *http.Cookie
	csrf   string
	org    string
}

type testerHeader struct {
	TesterID string `json:"tester_id"`
	issuedToken
}

func (f *httpFixture) call(method, path string, data any, headers map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	f.t.Helper()
	var raw []byte
	if data != nil {
		if value, ok := data.([]byte); ok {
			raw = value
		} else {
			var err error
			raw, err = canon.Marshal(data)
			if err != nil {
				f.t.Fatal(err)
			}
		}
	}
	r := httptest.NewRequest(method, fakeOrigin+path, bytes.NewReader(raw))
	if data != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, status int) []byte {
	t.Helper()
	if w.Code != status {
		t.Fatalf("HTTP %d, want %d, error %s", w.Code, status, w.Body.String())
	}
	if w.Header().Get("X-Request-ID") == "" {
		t.Fatal("missing request ID")
	}
	return w.Body.Bytes()
}

func decodeValue[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var result T
	if err := canon.Decode(raw, &result); err != nil {
		t.Fatalf("response does not match schema (%v)", err)
	}
	return result
}

func (f *httpFixture) startLogin(user string) (string, *http.Cookie) {
	f.t.Helper()
	w := f.call(http.MethodGet, "/v1/login/fake", nil, nil, nil)
	expect(f.t, w, http.StatusFound)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		f.t.Fatal("invalid OIDC binding cookie")
	}
	link, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	q := link.Query()
	q.Set("user", user)
	link.RawQuery = q.Encode()
	client := f.idp.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Get(link.String())
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		f.t.Fatal("fixture did not accept OIDC parameters")
	}
	callback, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	return callback.RequestURI(), cookies[0]
}

func (f *httpFixture) login(user string) cookieHeader {
	f.t.Helper()
	return f.signInAs(user)
}

func (f *httpFixture) org(c cookieHeader, method, path string, data any) *httptest.ResponseRecorder {
	return f.call(method, path, data, map[string]string{"X-CSRF-Token": c.csrf, "Origin": fakeOrigin}, c.cookie)
}

func (f *httpFixture) tester(t testerHeader, method, path string, data any) *httptest.ResponseRecorder {
	return f.call(method, path, data, map[string]string{"Authorization": "Bearer " + t.Token}, nil)
}

func (f *httpFixture) signup(name string) (testerHeader, ed25519.PrivateKey) {
	f.t.Helper()
	private := generateSigner(f.t)
	return f.signUpWith(name, private), private
}

func (f *httpFixture) addSigner(c cookieHeader, private ed25519.PrivateKey, dns string) listedKey {
	f.t.Helper()
	return decodeValue[listedKey](f.t, expect(f.t, f.enrol(c, private, dns), http.StatusCreated))
}

// enrol asks for a raw key with the proof that its holder takes part.
func (f *httpFixture) enrol(c cookieHeader, private ed25519.PrivateKey, dns string) *httptest.ResponseRecorder {
	f.t.Helper()
	options := decodeValue[struct {
		Ceremony  string `json:"ceremony_id"`
		Challenge []byte `json:"challenge"`
	}](f.t, expect(f.t, f.org(c, http.MethodPost, "/v1/org/keys/ed25519/options", nil), http.StatusOK))
	public := private.Public().(ed25519.PublicKey)
	return f.org(c, http.MethodPost, "/v1/org/keys/ed25519", map[string]any{
		"ceremony_id": options.Ceremony, "public_key": []byte(public), "dns_domain": dns,
		"signature": ed25519.Sign(private, sig.EnrolmentMessage(fakeOrigin, c.org, options.Challenge, public)),
	})
}

func generateSigner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private
}

func draftData(t *testing.T, org, tester string) draftRequest {
	t.Helper()
	target, err := grant.ParseSelector("portal.one.example.test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return draftRequest{
		OrgID: org, TesterID: tester,
		Targets: []grant.Target{{Selector: target}}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		Activities: []grant.Activity{grant.Recon}, Contact: "secret-contact@one.example.test", Notes: "private review note",
	}
}

func signedGrant(t *testing.T, private ed25519.PrivateKey, keyID string, raw []byte) signingRequest {
	t.Helper()
	if _, err := grant.Decode(raw); err != nil {
		t.Fatal(err)
	}
	e, err := sig.Sign(keyID, private, sig.PurposeGrant, canon.Sum(raw))
	if err != nil {
		t.Fatal(err)
	}
	return signingRequest{Signature: e}
}

func TestOIDCOnboardingAndIsolation(t *testing.T) {
	f := newServer(t, nil, Options{})
	path, binder := f.startLogin("alice")
	wrong := &http.Cookie{Name: loginCookie, Value: authz.Token()}
	expect(t, f.call(http.MethodGet, path, nil, nil, wrong), http.StatusUnauthorized)
	for _, repeated := range []string{"&state=" + authz.Token(), "&code=other", "&error=a&error=b"} {
		expect(t, f.call(http.MethodGet, path+repeated, nil, nil, binder), http.StatusUnauthorized)
	}
	// Providers may add response parameters at any time.
	expect(t, f.call(http.MethodGet, path+"&later_addition=1", nil, nil, binder), http.StatusSeeOther)
	expect(t, f.call(http.MethodGet, path, nil, nil, binder), http.StatusUnauthorized)
	f.idp.mu.Lock()
	exchanges := f.idp.exchanges
	f.idp.mu.Unlock()
	if exchanges != 1 {
		t.Fatalf("state/binder checks allowed %d code exchanges", exchanges)
	}
	for _, user := range []string{"wrong-audience", "wrong-nonce", "consumer"} {
		path, binder := f.startLogin(user)
		expect(t, f.call(http.MethodGet, path, nil, nil, binder), http.StatusUnauthorized)
	}

	alice := f.login("alice")
	f.idp.mu.Lock()
	token := f.idp.evidence["alice"]
	f.idp.mu.Unlock()
	path, binder = f.startLogin("impostor")
	expect(t, f.call(http.MethodGet, path, nil, nil, binder), http.StatusForbidden)
	other := f.login("other")
	if alice.org == other.org {
		t.Fatal("issuer shared between tenants collapsed organisation IDs")
	}
	err := f.app.log.View(t.Context(), func(r store.Reader) error {
		organisation, err := r.Organisation(alice.org)
		if err != nil {
			return err
		}
		if len(organisation.Evidence) != 0 || organisation.Entry.EvidenceDigest != canon.Sum([]byte(token)) {
			return fmt.Errorf("the ID token was stored, or its digest is wrong")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w := f.call(http.MethodGet, "/v1/orgs/ONE.EXAMPLE.TEST.", nil, nil, nil)
	data := expect(t, w, http.StatusOK)
	if bytes.Contains(data, []byte(token)) || !strings.Contains(w.Header().Get("Cache-Control"), "public") {
		t.Fatal("organisation record exposes private evidence or is not cacheable")
	}
	private := generateSigner(t)
	key := f.addSigner(alice, private, "")
	tester, _ := f.signup("First tester")
	foreignTester, _ := f.signup("Second tester")
	f.invite(alice, tester)
	raw := expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draftData(t, alice.org, "")), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	pending := expect(t, f.org(other, http.MethodGet, "/v1/org/drafts", nil), http.StatusOK)
	if bytes.Contains(pending, []byte(g.GrantID)) {
		t.Fatal("org B can see org A draft")
	}
	uri := "/v1/grants/" + g.GrantID
	expect(t, f.org(other, http.MethodGet, uri, nil), http.StatusNotFound)
	expect(t, f.tester(foreignTester, http.MethodGet, uri, nil), http.StatusNotFound)
	expect(t, f.tester(tester, http.MethodGet, uri, nil), http.StatusOK)
	expect(t, f.org(other, http.MethodPost, "/v1/org/drafts/"+g.GrantID+"/sign", signedGrant(t, private, key.KeyID, raw)), http.StatusNotFound)
	expect(t, f.org(other, http.MethodPost, "/v1/org/keys/"+key.KeyID+"/revoke", nil), http.StatusNotFound)
	expect(t, f.call(http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2},
		map[string]string{"Origin": "https://attacker.test", "X-CSRF-Token": alice.csrf}, alice.cookie), http.StatusForbidden)
	expect(t, f.call(http.MethodPost, "/v1/org/keys/ed25519", map[string]any{"public_key": private.Public()}, nil, alice.cookie), http.StatusForbidden)

	if strings.Contains(f.logs.String(), token) || strings.Contains(f.logs.String(), tester.Token) ||
		strings.Contains(f.logs.String(), binder.Value) || strings.Contains(f.logs.String(), "state=") ||
		strings.Contains(f.logs.String(), "secret-contact") {
		t.Fatal("private data in request logs")
	}
}

func TestTwoSignersPublicationAndRevocation(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	amir := f.login("amir")
	member := f.login("member")
	expect(t, f.org(member, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusForbidden)
	aPrivate, aSecond, bPrivate := generateSigner(t), generateSigner(t), generateSigner(t)
	aKey := f.addSigner(alice, aPrivate, "")
	aSecondKey := f.addSigner(alice, aSecond, "")
	bKey := f.addSigner(amir, bPrivate, "")
	tester, testerPrivate := f.signup("Private Test Team")
	raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 1}), http.StatusAccepted)
	path := "/v1/org/drafts/" + g.GrantID + "/sign"
	start := f.head()
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, aPrivate, aKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, aSecond, aSecondKey.KeyID, raw)), http.StatusConflict)
	if after := f.head(); after.Checkpoint != start.Checkpoint {
		t.Fatal("a partial approval published a checkpoint")
	}

	// Concurrent retries of the final approval commit one leaf, and both get it.
	sign := signedGrant(t, bPrivate, bKey.KeyID, raw)
	var requests sync.WaitGroup
	requests.Add(2)
	var responses [2]*httptest.ResponseRecorder
	for i := range responses {
		go func() {
			defer requests.Done()
			responses[i] = f.org(amir, http.MethodPost, path, sign)
		}()
	}
	requests.Wait()
	rawBundle := expect(t, responses[0], http.StatusOK)
	if !bytes.Equal(expect(t, responses[1], http.StatusOK), rawBundle) {
		t.Fatal("a repeated final approval got another bundle")
	}
	b, err := bundle.Decode(rawBundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Signatures) != 2 || len(b.IdentityEvidence) != 0 {
		t.Fatal("wrong signature count or exposed OIDC token")
	}
	after := f.head()
	if after.Size != start.Size+1 || string(after.Checkpoint) != b.Checkpoint {
		t.Fatal("bundle and checkpoint differ from atomic publication")
	}
	privateURI := "/v1/grants/" + g.GrantID
	expect(t, f.tester(tester, http.MethodGet, privateURI+"/bundle", nil), http.StatusOK)
	assertPublicProofs(t, f, start, after, b)
	assertVerdict(t, f, jsontext.Value(rawBundle), nil, verify.Valid, false)
	nonce := decodeValue[struct {
		Nonce     []byte    `json:"nonce"`
		ExpiresAt time.Time `json:"expires_at"`
	}](t, expect(t, f.call(http.MethodGet, "/v1/verify/nonce", nil, nil, nil), http.StatusOK))
	proof := testerResponse{nonce.Nonce, ed25519.Sign(testerPrivate, verify.TesterMessage(verify.TesterNonce(nonce.Nonce), fakeOrigin, b.Issue.Entry.GrantDigest, "portal.one.example.test"))}
	assertVerdict(t, f, jsontext.Value(rawBundle), &proof, verify.Valid, true)
	assertVerdict(t, f, jsontext.Value(rawBundle), &proof, verify.Invalid, false)

	issued := decodeValue[struct {
		issuedToken
		ExpiresAt time.Time `json:"expires_at"`
	}](t, expect(t, f.tester(tester, http.MethodPost, privateURI+"/presenters", nil), http.StatusCreated))
	presenterBody := map[string]string{"grant_id": g.GrantID, "presenter_token": issued.Token, "target": "portal.one.example.test"}
	present := decodeValue[verify.Verdict](t, expect(t, f.call(http.MethodPost, "/v1/verify", presenterBody, nil, nil), http.StatusOK))
	if present.Status != verify.Valid || present.Untrusted != nil {
		t.Fatal("presenter verification gave wrong status or disclosed private text")
	}
	expect(t, f.tester(testerHeader{issuedToken: issued.issuedToken}, http.MethodGet, privateURI, nil), http.StatusUnauthorized)

	revokeURI := "/v1/org/grants/" + g.GrantID + "/revoke"
	options := decodeValue[signOptionsResponse](t, expect(t,
		f.org(alice, http.MethodPost, revokeURI+"/options", keySelection{aKey.KeyID}), http.StatusOK))
	envelope, err := sig.Sign(aKey.KeyID, aPrivate, sig.PurposeRevocation, options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.org(alice, http.MethodPost, revokeURI, signingRequest{Signature: envelope, Ceremony: options.CeremonyID}), http.StatusOK)
	assertVerdict(t, f, jsontext.Value(rawBundle), nil, verify.Revoked, false)
	got := decodeValue[verify.Verdict](t, expect(t, f.call(http.MethodPost, "/v1/verify", presenterBody, nil, nil), http.StatusOK))
	if got.Status != verify.Revoked {
		t.Fatal(got.Status)
	}
	expect(t, f.tester(tester, http.MethodDelete, privateURI+"/presenters/"+issued.ID, nil), http.StatusNoContent)
	expect(t, f.call(http.MethodPost, "/v1/verify", presenterBody, nil, nil), http.StatusNotFound)
	verifyPrivacy(t, f, g.GrantID)
	assertAudit(t, f, tester)
}

type issuedPage struct {
	Grants []issuedSummary `json:"grants"`
	Cursor int64           `json:"next_cursor"`
	More   bool            `json:"has_more"`
}

// An organisation can list its issued grants and turn the digest of a public
// log event into the grant ID that revocation needs.
func TestOrganisationListsIssuedGrants(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	other := f.login("other")
	list := func(c cookieHeader, params string) issuedPage {
		t.Helper()
		return decodeValue[issuedPage](t, expect(t, f.org(c, http.MethodGet, "/v1/org/grants"+params, nil), http.StatusOK))
	}
	newDraft := func() ([]byte, grant.Grant) {
		t.Helper()
		raw := expect(t, f.org(x.org, http.MethodPost, "/v1/org/drafts", draftData(t, "", x.tester.TesterID)), http.StatusCreated)
		return raw, decodeValue[grant.Grant](t, raw)
	}
	newDraft() // stays pending between the two issued grants
	raw, second := newDraft()
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/drafts/"+second.GrantID+"/sign",
		signedGrant(t, x.private, x.key.KeyID, raw)), http.StatusOK)

	// An issued grant is listed even if its published flag was not updated.
	if _, err := f.app.state.ExecContext(t.Context(), "UPDATE server_drafts SET published=0 WHERE id=?", x.grant.GrantID); err != nil {
		t.Fatal(err)
	}
	all := list(x.org, "")
	if len(all.Grants) != 2 || all.More || all.Grants[0].ID != x.grant.GrantID || all.Grants[1].ID != second.GrantID {
		t.Fatalf("unexpected issued grants %+v", all)
	}
	digest := x.bundle.Issue.Entry.GrantDigest
	first := all.Grants[0]
	if first.Digest != digest || !first.IssuedAt.Equal(x.grant.IssuedAt) || !first.NotBefore.Equal(x.grant.NotBefore) ||
		!first.NotAfter.Equal(x.grant.NotAfter) || len(first.SignerKeyIDs) != 1 || first.SignerKeyIDs[0] != x.key.KeyID ||
		first.RevokedAt != nil {
		t.Fatalf("unexpected grant summary %+v", first)
	}
	var paged []string
	page := issuedPage{More: true}
	for range 3 {
		if !page.More {
			t.Fatal("paging ended early")
		}
		page = list(x.org, fmt.Sprintf("?cursor=%d&limit=1", page.Cursor))
		for _, g := range page.Grants {
			paged = append(paged, g.ID)
		}
	}
	if page.More || len(paged) != 2 || paged[0] != x.grant.GrantID || paged[1] != second.GrantID {
		t.Fatalf("unexpected pages %v, more=%t", paged, page.More)
	}

	// Look up the digest as the monitor prints it and as other routes take it.
	padded := url.QueryEscape(base64.StdEncoding.EncodeToString(digest[:]))
	for _, form := range []string{fmt.Sprintf("%x", digest), encodeURL(digest[:]), padded} {
		if got := list(x.org, "?digest="+form); len(got.Grants) != 1 || got.Grants[0].ID != x.grant.GrantID || got.More {
			t.Fatalf("digest %s gave %+v", form, got)
		}
		if got := list(other, "?digest="+form); len(got.Grants) != 0 {
			t.Fatal("another organisation resolved the digest")
		}
	}
	if got := list(other, ""); len(got.Grants) != 0 {
		t.Fatal("another organisation can list the grants")
	}
	for _, params := range []string{"?digest=", "?digest=abcd", "?limit=0", "?unknown=1", "?limit=1&digest=" + encodeURL(digest[:])} {
		expect(t, f.org(x.org, http.MethodGet, "/v1/org/grants"+params, nil), http.StatusBadRequest)
	}
	expect(t, f.call(http.MethodGet, "/v1/org/grants", nil, nil, nil), http.StatusUnauthorized)
	expect(t, f.tester(x.tester, http.MethodGet, "/v1/org/grants", nil), http.StatusUnauthorized)

	// The listed ID is enough to revoke, and the list then shows it.
	uri := "/v1/org/grants/" + first.ID + "/revoke"
	options := decodeValue[signOptionsResponse](t, expect(t,
		f.org(x.org, http.MethodPost, uri+"/options", keySelection{x.key.KeyID}), http.StatusOK))
	envelope, err := sig.Sign(x.key.KeyID, x.private, sig.PurposeRevocation, options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.org(x.org, http.MethodPost, uri, signingRequest{Signature: envelope, Ceremony: options.CeremonyID}), http.StatusOK)
	all = list(x.org, "")
	if len(all.Grants) != 2 || all.Grants[0].RevokedAt == nil || !all.Grants[0].RevokedAt.Equal(options.RevokedAt) ||
		all.Grants[1].RevokedAt != nil {
		t.Fatalf("unexpected revocation state %+v", all)
	}
}

func (f *httpFixture) head() checkpointResponse {
	f.t.Helper()
	return decodeValue[checkpointResponse](f.t,
		expect(f.t, f.call(http.MethodGet, "/v1/log/checkpoints/latest", nil, nil, nil), http.StatusOK))
}

func assertPublicProofs(t *testing.T, f *httpFixture, start, after checkpointResponse, b bundle.Bundle) {
	t.Helper()
	get := func(path string) []byte {
		return expect(t, f.call(http.MethodGet, "/v1/log/"+path, nil, nil, nil), http.StatusOK)
	}
	cp := decodeValue[checkpointResponse](t, get("checkpoints/"+strconv.FormatInt(after.Size, 10)))
	newHead, err := tlog.VerifyCheckpoint([]byte(cp.Checkpoint), f.config.LogOrigin, f.app.signer.VerifierKey())
	if err != nil {
		t.Fatal(err)
	}
	oldHead, err := tlog.VerifyCheckpoint([]byte(start.Checkpoint), f.config.LogOrigin, f.app.signer.VerifierKey())
	if err != nil {
		t.Fatal(err)
	}
	proof := decodeValue[tlog.ConsistencyProof](t, get(fmt.Sprintf("proofs/consistency?from=%d&to=%d", start.Size, after.Size)))
	if err := tlog.VerifyConsistency(oldHead, newHead, proof); err != nil {
		t.Fatal(err)
	}
	inclusion := decodeValue[tlog.InclusionProof](t, get(fmt.Sprintf("proofs/inclusion?index=%d&size=%d", b.Issue.Proof.Index, after.Size)))
	if err := tlog.VerifyInclusion(newHead, b.Issue.Entry, inclusion); err != nil {
		t.Fatal(err)
	}
	feed := decodeValue[struct {
		Entries []publicEntry `json:"entries"`
		Cursor  int64         `json:"next_cursor"`
		More    bool          `json:"has_more"`
		Size    int64         `json:"tree_size"`
	}](t, get("orgs/"+b.Grant.OrgID+"/entries?cursor=0&limit=1"))
	if len(feed.Entries) != 1 || feed.Cursor != feed.Entries[0].Index+1 || !feed.More || feed.Size != after.Size {
		t.Fatal("incorrect feed pagination")
	}
}

func assertVerdict(t *testing.T, f *httpFixture, b jsontext.Value, proof *testerResponse, want verify.Status, bound bool) {
	t.Helper()
	raw := expect(t, f.call(http.MethodPost, "/v1/verify", map[string]any{
		"bundle": b, "target": "portal.one.example.test", "tester_proof": proof,
	}, nil, nil), http.StatusOK)
	got := decodeValue[verify.Verdict](t, raw)
	if got.Status != want || got.TesterBound != bound {
		t.Fatalf("unexpected verdict %s or tester_bound=%t (%v)", got.Status, got.TesterBound, got.Reasons)
	}
}

func verifyPrivacy(t *testing.T, f *httpFixture, grantID string) {
	t.Helper()
	head := f.head()
	for i := range head.Size {
		w := f.call(http.MethodGet, fmt.Sprintf("/v1/log/entries/%d", i), nil, nil, nil)
		entry := expect(t, w, http.StatusOK)
		for _, private := range []string{grantID, "Private Test Team", "portal.one.example.test", "secret-contact", "private review note", "not_before", "not_after", "targets"} {
			if bytes.Contains(entry, []byte(private)) {
				t.Fatalf("leaf %d leaked %s", i, private)
			}
		}
	}
}

func assertAudit(t *testing.T, f *httpFixture, tester testerHeader) {
	t.Helper()
	var requests, success int
	row := f.app.state.QueryRowContext(t.Context(), `SELECT
		count(*) FILTER(WHERE action='grant.issue.requested'), count(*) FILTER(WHERE action='grant.issue') FROM server_audit`)
	if err := row.Scan(&requests, &success); err != nil || requests != 1 || success != 1 {
		t.Fatalf("unexpected issue audit rows (%d,%d)", requests, success)
	}
	var digest []byte
	err := f.app.state.QueryRowContext(t.Context(), "SELECT digest FROM server_tokens WHERE id=?", tester.ID).Scan(&digest)
	want := authz.Digest(tester.Token)
	if err != nil || !bytes.Equal(digest, want[:]) || bytes.Equal(digest, []byte(tester.Token)) {
		t.Fatal("expected only the token digest at rest")
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return f[name], nil
}

func TestDNSAssuranceAndRateAndSizeLimits(t *testing.T) {
	priv := generateSigner(t)
	pub := priv.Public().(ed25519.PublicKey)
	fingerprint := canon.Sum(pub)
	f := newServer(t, func(c *Config) { c.MaxRequestBytes = 1024 }, Options{
		Resolver: fakeResolver{"_scopex.one.example.test.": {base64.StdEncoding.EncodeToString(fingerprint[:])}},
	})
	member := f.login("member")
	key := f.addSigner(member, priv, "one.example.test")
	if key.Assurance != tlog.SignerDomainControl {
		t.Fatal(key.Assurance)
	}
	plain := f.addSigner(member, generateSigner(t), "")
	if plain.Assurance != tlog.IDPMember {
		t.Fatal(plain.Assurance)
	}
	expect(t, f.enrol(member, priv, "another.example.test"), http.StatusNotFound)
	expect(t, f.call(http.MethodPost, "/v1/testers", bytes.Repeat([]byte("0"), 1025), nil, nil), http.StatusRequestEntityTooLarge)
	req := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/testers",
		io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("0"), 1025))))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, req)
	expect(t, w, http.StatusRequestEntityTooLarge)
	expect(t, f.call(http.MethodPost, "/v1/testers", []byte(`{"name":"a","name":"b","public_key":""}`), nil, nil), http.StatusBadRequest)
	expect(t, f.org(member, http.MethodPost, "/v1/org/keys/webauthn/options", []byte(`{"unexpected":true}`)), http.StatusBadRequest)
	expect(t, f.call(http.MethodGet, "/healthz", []byte(`{"unexpected":true}`), nil, nil), http.StatusBadRequest)
	tester, _ := f.signup("unexpected body test")
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/tokens", []byte(`{"unexpected":true}`)), http.StatusBadRequest)
}

func TestPerIPAndPerAccountLimits(t *testing.T) {
	f := newServer(t, func(c *Config) { c.IPPerMinute = 2 }, Options{})
	for i := 0; i < 3; i++ {
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		expect(t, f.call(http.MethodGet, "/v1/log/checkpoints/latest", nil,
			map[string]string{"X-Real-IP": fmt.Sprintf("192.0.2.%d", i+1)}, nil), want)
	}
	g := newServer(t, func(c *Config) { c.AccountPerMinute = 1 }, Options{})
	tester, _ := g.signup("rate-test")
	expect(t, g.tester(tester, http.MethodPost, "/v1/tester/tokens", nil), http.StatusCreated)
	req := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/tester/tokens", nil)
	req.RemoteAddr = "192.0.2.100:12345"
	req.Header.Set("Authorization", "Bearer "+tester.Token)
	h := httptest.NewRecorder()
	g.app.ServeHTTP(h, req)
	expect(t, h, http.StatusTooManyRequests)
	if h.Header().Get("Retry-After") == "" {
		t.Fatal("rate limit lacks Retry-After")
	}
}
