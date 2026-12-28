package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

type issuedFixture struct {
	org     cookieHeader
	key     listedKey
	private ed25519.PrivateKey
	tester  testerHeader
	grant   grant.Grant
	raw     []byte
	bundle  bundle.Bundle
}

// issueOne publishes a single-signer grant for portal.one.example.test.
func issueOne(t *testing.T, f *httpFixture) issuedFixture {
	t.Helper()
	x := issuedFixture{org: f.login("alice"), private: generateSigner(t)}
	x.key = f.addSigner(x.org, x.private, "")
	x.tester, _ = f.signup("Status Team")
	raw := expect(t, f.org(x.org, http.MethodPost, "/v1/org/drafts", draftData(t, "", x.tester.TesterID)), http.StatusCreated)
	x.grant = decodeValue[grant.Grant](t, raw)
	x.raw = expect(t, f.org(x.org, http.MethodPost, "/v1/org/drafts/"+x.grant.GrantID+"/sign",
		signedGrant(t, x.private, x.key.KeyID, raw)), http.StatusOK)
	var err error
	if x.bundle, err = bundle.Decode(x.raw); err != nil {
		t.Fatal(err)
	}
	return x
}

func (f *httpFixture) httpRevocations() verify.RevocationStatusFunc {
	return func(_ context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
		w := f.call(http.MethodPost, "/v1/revocation-status", q, nil, nil)
		if w.Code != http.StatusOK {
			return verify.RevocationStatus{}, fmt.Errorf("HTTP %d", w.Code)
		}
		return verify.DecodeRevocationStatus(w.Body.Bytes())
	}
}

func (f *httpFixture) offlinePolicy(lookup verify.RevocationStatusLookup) verify.Policy {
	return verify.Policy{LogOrigin: f.config.LogOrigin, LogVerifierKey: f.app.signer.VerifierKey(),
		WebAuthn: f.app.webPolicy, RevocationStatus: lookup}
}

// F4: status answers are signed, proved and accepted by the core verifier for
// grants and keys; a revocation is proved, not asserted.
func TestSignedRevocationStatusVerifiesWithCore(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	head, err := tlog.ReadCheckpoint([]byte(x.bundle.Checkpoint))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	got := verify.Verify(ctx, x.bundle, "portal.one.example.test", time.Now().UTC(), f.offlinePolicy(f.httpRevocations()), nil)
	if got.Status != verify.Valid || slices.Contains(got.Reasons, verify.RevocationUnverified) {
		t.Fatalf("signed status not accepted: %s %v", got.Status, got.Reasons)
	}
	digest := encodeURL(x.bundle.Issue.Entry.GrantDigest[:])
	for _, path := range []string{
		fmt.Sprintf("/v1/log/orgs/%s/grants/%s/revocation?from=%d", x.org.org, digest, head.Size),
		fmt.Sprintf("/v1/log/orgs/%s/keys/%s/revocation?from=%d&grant=%s", x.org.org, x.key.KeyID, head.Size, digest),
	} {
		status, err := verify.DecodeRevocationStatus(expect(t, f.call(http.MethodGet, path, nil, nil, nil), http.StatusOK))
		if err != nil || status.NotRevoked == "" || len(status.Revocations) != 0 {
			t.Fatalf("%s: %v %+v", path, err, status)
		}
	}
	expect(t, f.call(http.MethodGet, fmt.Sprintf("/v1/log/orgs/%s/keys/other/revocation?from=%d&grant=%s",
		x.org.org, head.Size, digest), nil, nil, nil), http.StatusNotFound)
	expect(t, f.call(http.MethodPost, "/v1/revocation-status", map[string]any{"v": 1, "org_id": x.org.org,
		"grant_digest": x.bundle.Issue.Entry.GrantDigest, "signer_key_ids": []string{x.key.KeyID}, "from": 0}, nil, nil), http.StatusBadRequest)

	// Retire the signing key after issuance: the proved key.revoke leaf
	// reaches the verifier, which reports it.
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/"+x.key.KeyID+"/revoke", nil), http.StatusOK)
	got = verify.Verify(ctx, x.bundle, "portal.one.example.test", time.Now().UTC(), f.offlinePolicy(f.httpRevocations()), nil)
	if got.Status != verify.ValidWithWarnings || !slices.Contains(got.Reasons, verify.KeyRevokedAfterIssuance) {
		t.Fatalf("key revocation not proved: %s %v", got.Status, got.Reasons)
	}

	// Revoke the grant with a second key: the revocation leaf is proved.
	second := generateSigner(t)
	k2 := f.addSigner(x.org, second, "")
	uri := "/v1/org/grants/" + x.grant.GrantID + "/revoke"
	options := decodeValue[signOptionsResponse](t, expect(t, f.org(x.org, http.MethodPost, uri+"/options", keySelection{k2.KeyID}), http.StatusOK))
	envelope, err := sig.Sign(k2.KeyID, second, sig.PurposeRevocation, options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.org(x.org, http.MethodPost, uri, signingRequest{Signature: envelope, Ceremony: options.CeremonyID}), http.StatusOK)
	got = verify.Verify(ctx, x.bundle, "portal.one.example.test", time.Now().UTC(), f.offlinePolicy(f.httpRevocations()), nil)
	if got.Status != verify.Revoked {
		t.Fatalf("grant revocation not proved: %s %v", got.Status, got.Reasons)
	}
	// The server's own /v1/verify uses the same signed status.
	assertVerdict(t, f, x.raw, nil, verify.Revoked, false)
}

// F5: drafts carry the core breadth limits; asserted targets are flagged on
// the review page and /v1/verify passes the core verdict through unchanged.
func TestDraftBreadthAndAssertedTargets(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	private := generateSigner(t)
	key := f.addSigner(alice, private, "")
	tester, _ := f.signup("Breadth Team")
	for _, broad := range []string{"0.0.0.0/0", "::/0", "*.com", "10.0.0.0/8", "2001:db8::/32", "*.co.uk"} {
		selector, err := grant.ParseSelector(broad)
		if err != nil {
			continue // rejected by the parser already
		}
		d := draftData(t, "", tester.TesterID)
		d.Targets = []grant.Target{{Selector: selector}}
		expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", d), http.StatusBadRequest)
	}
	third, err := grant.ParseSelector("victim-bank.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	d := draftData(t, "", tester.TesterID)
	d.Targets = append(d.Targets, grant.Target{Selector: third})
	raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", d), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	if g.Targets[1].Basis != grant.Asserted || g.Targets[0].Basis != grant.OrgDomain {
		t.Fatalf("basis not recorded: %+v", g.Targets)
	}
	shared := string(expect(t, f.call(http.MethodGet, "/shared.js", nil, nil, nil), http.StatusOK))
	page := string(expect(t, f.call(http.MethodGet, "/ceremony.js", nil, nil, nil), http.StatusOK))
	if !strings.Contains(shared, `/(?! )[\p{Cf}\p{Z}\p{Cc}\p{Default_Ignorable_Code_Point}]/gu`) {
		t.Fatal("review page leaves invisible characters in a grant's text invisible")
	}
	html := string(expect(t, f.call(http.MethodGet, "/passkeys", nil, nil, nil), http.StatusOK))
	if at := strings.Index(html, `id="fingerprint"`); at < 0 || at > strings.Index(html, `id="tester"`) {
		t.Fatal("the tester's free text stands before the calculated fingerprint, so it can imitate it")
	}
	if !strings.Contains(page, `target.basis === "asserted"`) || !strings.Contains(page, `"Asserted: "`) {
		t.Fatal("review page does not flag asserted targets")
	}
	rawBundle := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts/"+g.GrantID+"/sign",
		signedGrant(t, private, key.KeyID, raw)), http.StatusOK)
	for _, target := range []string{"victim-bank.co.uk", "portal.one.example.test"} {
		got := decodeValue[verify.Verdict](t, expect(t, f.call(http.MethodPost, "/v1/verify",
			map[string]any{"bundle": jsontext.Value(rawBundle), "target": target}, nil, nil), http.StatusOK))
		var want verify.Verdict
		if err := f.app.log.View(t.Context(), func(view store.Reader) error {
			now := time.Now().UTC()
			policy := f.offlinePolicy(verify.RevocationStatusFunc(
				func(_ context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
					return evidence.Status(view, q, f.app.signer, now)
				}))
			policy.KeyIdentity = verify.DNSIdentity{Resolver: f.app.resolver}
			want = verify.VerifyBytes(t.Context(), rawBundle, target, now, policy, nil)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got.Status != want.Status || !slices.Equal(got.Reasons, want.Reasons) || got.V != want.V {
			t.Fatalf("%s: server verdict %s %v, core %s %v", target, got.Status, got.Reasons, want.Status, want.Reasons)
		}
		if target == "victim-bank.co.uk" && (got.Status != verify.ValidWithWarnings || !slices.Contains(got.Reasons, verify.TargetBasisAsserted)) {
			t.Fatalf("asserted target verdict %s %v", got.Status, got.Reasons)
		}
	}
}

func (f *httpFixture) callFrom(remote, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, fakeOrigin+path, nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	return w
}

// F3: 10,000 anonymous login starts and nonce requests from four addresses do
// not block a real sign-in or a revocation, and leave bounded state.
func TestAnonymousFloodDoesNotBlockSignInOrRevocation(t *testing.T) {
	f := newServer(t, func(c *Config) { c.IPPerMinute = 100000 }, Options{})
	sources := []string{"198.51.100.1:1000", "198.51.100.2:1000", "[2001:db8:1::%x]:1000", "[2001:db8:2::%x]:1000"}
	for i := range 10000 {
		remote := sources[i%4]
		if strings.Contains(remote, "%x") {
			remote = fmt.Sprintf(remote, i) // rotate addresses inside one /64
		}
		expect(t, f.callFrom(remote, http.MethodGet, "/v1/login/fake"), http.StatusFound)
		expect(t, f.callFrom(remote, http.MethodGet, "/v1/verify/nonce"), http.StatusOK)
	}
	if n := f.app.usedLogins.Len(); n != 0 {
		t.Fatalf("anonymous login starts stored %d entries", n)
	}
	if n := f.app.nonces.Len(); n > 4*anonymousQuota {
		t.Fatalf("nonce table holds %d entries for four clients", n)
	}
	x := issueOne(t, f)
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/"+x.key.KeyID+"/revoke", nil), http.StatusOK)
	nonce := expect(t, f.call(http.MethodGet, "/v1/verify/nonce", nil, nil, nil), http.StatusOK)
	if len(nonce) == 0 {
		t.Fatal("real client got no nonce")
	}
}

// F3: an IPv6 /64 shares one rate bucket however many addresses it uses, and
// a full limiter does not refuse a new client.
func TestIPv6RateLimitBySlash64(t *testing.T) {
	f := newServer(t, func(c *Config) { c.IPPerMinute = 10 }, Options{})
	limited := 0
	for i := range 100 {
		if f.callFrom(fmt.Sprintf("[2001:db8:7::%x]:1", i+1), http.MethodGet, "/v1/log/checkpoints/latest").Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 90 {
		t.Fatalf("one /64 made %d requests past a limit of 10", 100-limited)
	}
	expect(t, f.callFrom("[2001:db8:8::1]:1", http.MethodGet, "/v1/log/checkpoints/latest"), http.StatusOK)
}

// F3: the login cookie is sealed, bound to the provider and state, expires and
// is single use.
func TestStatelessLoginCookie(t *testing.T) {
	f := newServer(t, nil, Options{})
	now := time.Now().UTC()
	x := loginState{V: 1, Provider: "fake", State: "s", Nonce: "n", PKCE: "p", Expires: now.Add(time.Minute).Unix()}
	x.State, x.Nonce, x.PKCE = authz.Token(), authz.Token(), authz.Token()
	a, _ := f.app.sealLogin(x)
	b, _ := f.app.sealLogin(x)
	if a == b {
		t.Fatal("cookie nonce is not random")
	}
	if got, ok := f.app.openLogin(a, now); !ok || got != x {
		t.Fatal("sealed cookie did not open")
	}
	if _, ok := f.app.openLogin(a, now.Add(2*time.Minute)); ok {
		t.Fatal("expired cookie opened")
	}
	raw := []byte(a)
	raw[len(raw)-2] ^= 1
	if _, ok := f.app.openLogin(string(raw), now); ok {
		t.Fatal("tampered cookie opened")
	}
	other := newServer(t, nil, Options{})
	if _, ok := other.app.openLogin(a, now); ok {
		t.Fatal("cookie opened under another restart's key")
	}
}

// invite issues an invitation as an enrolled signer and redeems it as tester.
func (f *httpFixture) invite(org cookieHeader, tester testerHeader) {
	f.t.Helper()
	code := decodeValue[struct {
		ID        string    `json:"invitation_id"`
		Code      string    `json:"invitation_code"`
		ExpiresAt time.Time `json:"expires_at"`
	}](f.t, expect(f.t, f.org(org, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated))
	got := decodeValue[map[string]string](f.t, expect(f.t, f.tester(tester, http.MethodPost, "/v1/tester/invitations",
		map[string]string{"invitation_code": code.Code}), http.StatusOK))
	if got["org_id"] != org.org {
		f.t.Fatal("invitation redeemed for the wrong organisation")
	}
}

// F11: testers draft only for organisations that allowed them; drafts are
// capped per tester and per organisation, expire after 14 days and are
// deleted; sign-up is rate limited per address.
func TestTesterAllowListCapsAndExpiry(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	tester, testerPrivate := f.signup("Uninvited")
	draft := draftData(t, alice.org, "")
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draft), http.StatusForbidden)
	// Only an enrolled signer can invite.
	expect(t, f.org(alice, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusForbidden)
	f.addSigner(alice, generateSigner(t), "")
	code := decodeValue[map[string]jsontext.Value](t, expect(t, f.org(alice, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated))
	var invitation string
	if err := canon.Decode(code["invitation_code"], &invitation); err != nil {
		t.Fatal(err)
	}
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/invitations", map[string]string{"invitation_code": invitation}), http.StatusOK)
	other, _ := f.signup("Second")
	expect(t, f.tester(other, http.MethodPost, "/v1/tester/invitations", map[string]string{"invitation_code": invitation}), http.StatusNotFound)
	expect(t, f.tester(other, http.MethodPost, "/v1/tester/drafts", draft), http.StatusForbidden)

	// Allow-list by fingerprint, then remove it again.
	public := testerPrivate.Public().(ed25519.PublicKey)
	fingerprint, _ := sig.KeyFingerprint(sig.Ed25519, public)
	expect(t, f.org(alice, http.MethodDelete, "/v1/org/testers/"+encodeURL(fingerprint[:]), nil), http.StatusNoContent)
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draft), http.StatusForbidden)
	expect(t, f.org(alice, http.MethodPost, "/v1/org/testers", map[string]any{"fingerprint": fingerprint[:]}), http.StatusNoContent)

	for range maxDraftsPerTester {
		expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draft), http.StatusCreated)
	}
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draft), http.StatusTooManyRequests)

	// Age the drafts past 14 days: they disappear from the queue and free the
	// cap. A request deletes them, but looks for them once a minute at most.
	f.setClock(time.Now().Add(2 * time.Minute))
	if _, err := f.app.state.ExecContext(t.Context(), `UPDATE server_drafts SET created=created-?`,
		int64((draftLifetime + time.Hour).Seconds())); err != nil {
		t.Fatal(err)
	}
	pending := expect(t, f.org(alice, http.MethodGet, "/v1/org/drafts", nil), http.StatusOK)
	if strings.Contains(string(pending), `"grant_id"`) {
		t.Fatal("expired drafts still listed")
	}
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draft), http.StatusCreated)
	var count int
	if err := f.app.state.QueryRowContext(t.Context(), `SELECT count(*) FROM server_drafts`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expired drafts not deleted: %d %v", count, err)
	}
}

func TestTesterSignupRateLimitedPerAddress(t *testing.T) {
	f := newServer(t, nil, Options{})
	private := generateSigner(t)
	created := 0
	for range signupsPerHour + 5 {
		if f.call(http.MethodPost, "/v1/testers", f.signupChallenge().answer("flood", private), nil, nil).Code == http.StatusCreated {
			created++
		}
	}
	if created != signupsPerHour {
		t.Fatalf("%d sign-ups from one address in an hour", created)
	}
	body, err := canon.Marshal(f.signupChallenge().answer("other", private))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, fakeOrigin+"/v1/testers", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.9:1"
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	expect(t, w, http.StatusCreated)
}

type lateHandler struct {
	mu sync.Mutex
	h  http.Handler
}

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	h := l.h
	l.mu.Unlock()
	if h == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}

// pendingCalendar answers every digest with a pending attestation naming itself.
func pendingCalendar(t *testing.T) *httptest.Server {
	var calendar *httptest.Server
	calendar = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/digest" {
			http.NotFound(w, r)
			return
		}
		w.Write(calendarPending(calendar.URL))
	}))
	t.Cleanup(calendar.Close)
	return calendar
}

func calendarPending(base string) []byte {
	const pendingTag = "\x83\xdf\xe3\x0d\x2e\xf9\x0c\x8e"
	uri := binary.AppendUvarint(nil, uint64(len(base)))
	uri = append(uri, base...)
	out := append([]byte{0}, pendingTag...)
	out = binary.AppendUvarint(out, uint64(len(uri)))
	return append(out, uri...)
}

// Design gap 1: scopexd collects witness cosignatures after publication and
// anchors checkpoints; bundles and the anchoring endpoint carry the evidence.
func TestAnchoringAttachesCosignaturesAndTimestamp(t *testing.T) {
	seed := make([]byte, 32)
	rand.Read(seed)
	signer, err := cosign.NewSigner("witness.example.test", "ed25519", seed)
	if err != nil {
		t.Fatal(err)
	}
	late := &lateHandler{}
	witnessServer := httptest.NewServer(late)
	t.Cleanup(witnessServer.Close)
	calendar := pendingCalendar(t)
	f := newServer(t, func(c *Config) {
		c.IPPerMinute = 100000
		c.Anchoring = &AnchoringConfig{
			Witnesses: []WitnessConfig{{URL: witnessServer.URL, Key: signer.VerifierKey()}},
			Calendars: []string{calendar.URL}, BitcoinExplorer: calendar.URL, IntervalSeconds: 1,
			ProgressFile: filepath.Join(t.TempDir(), "anchor.progress"),
		}
	}, Options{})
	witness, err := anchor.OpenWitness(t.Context(), filepath.Join(t.TempDir(), "witness.sqlite"), signer, []string{f.app.signer.VerifierKey()}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { witness.Close() })
	late.mu.Lock()
	late.h = witness.Handler()
	late.mu.Unlock()

	x := issueOne(t, f)
	eventually(t, "a cosignature on the newest checkpoint", func() bool {
		return len(f.evidence(strconv.FormatInt(f.head().Size, 10)+"/anchoring").Cosignatures) > 0
	})
	eventually(t, "a timestamped checkpoint", func() bool {
		return f.call(http.MethodGet, "/v1/log/checkpoints/timestamped", nil, nil, nil).Code == http.StatusOK
	})
	if len(f.evidence("timestamped").TimestampProof) == 0 {
		t.Fatal("the timestamped checkpoint has no proof")
	}
	raw := expect(t, f.tester(x.tester, http.MethodGet, "/v1/grants/"+x.grant.GrantID+"/bundle", nil), http.StatusOK)
	b, err := bundle.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Cosignatures) == 0 {
		t.Fatal("served bundle carries no witness cosignature")
	}
}

func (f *httpFixture) evidence(path string) anchoringResponse {
	f.t.Helper()
	return decodeValue[anchoringResponse](f.t,
		expect(f.t, f.call(http.MethodGet, "/v1/log/checkpoints/"+path, nil, nil, nil), http.StatusOK))
}

// A witness or calendar that accepts a request and never answers does not hold
// up issuance or revocation.
func TestAnchoringFailuresDoNotBlockWrites(t *testing.T) {
	asked := make(chan struct{}, 1)
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) // Only then is the end of the connection noticed.
		if strings.HasSuffix(r.URL.Path, "/add-checkpoint") {
			select {
			case asked <- struct{}{}:
			default:
			}
		}
		<-r.Context().Done()
	}))
	t.Cleanup(silent.Close)
	seed := make([]byte, 32)
	signer, err := cosign.NewSigner("witness.example.test", "ed25519", seed)
	if err != nil {
		t.Fatal(err)
	}
	f := newServer(t, func(c *Config) {
		c.Anchoring = &AnchoringConfig{
			Witnesses: []WitnessConfig{{URL: silent.URL, Key: signer.VerifierKey()}},
			Calendars: []string{silent.URL}, BitcoinExplorer: silent.URL, IntervalSeconds: 1,
			ProgressFile: filepath.Join(t.TempDir(), "anchor.progress"),
		}
	}, Options{})
	select {
	case <-asked:
	case <-time.After(15 * time.Second):
		t.Fatal("the witness was not asked")
	}
	started := time.Now()
	x := issueOne(t, f)
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/"+x.key.KeyID+"/revoke", nil), http.StatusOK)
	// The server gives a witness 30 seconds. This bound leaves room for a slow machine.
	if took := time.Since(started); took > cosignTimeout/3 {
		t.Fatalf("issuing and revoking took %s while a witness did not answer", took)
	}
}

// Item 6: sessions survive a restart, stored only as hashes, so an
// organisation can still revoke after a deploy; logout ends them.
func TestSessionsSurviveRestart(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	f.app = nil
	app, err := New(t.Context(), f.config, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.app = app
	var stored int
	if err := app.state.QueryRowContext(t.Context(), `SELECT count(*) FROM server_sessions WHERE digest=? OR csrf=?`,
		[]byte(x.org.cookie.Value), x.org.cookie.Value).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("session secret stored in clear: %d %v", stored, err)
	}
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/"+x.key.KeyID+"/revoke", nil), http.StatusOK)
	expect(t, f.org(x.org, http.MethodPost, "/v1/logout", nil), http.StatusNoContent)
	expect(t, f.call(http.MethodGet, "/v1/session", nil, nil, x.org.cookie), http.StatusUnauthorized)
}
