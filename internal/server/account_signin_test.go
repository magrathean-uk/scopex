package server

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/store"
)

// setClock moves the server to a fixed time. The provider keeps the real one.
func (f *httpFixture) setClock(at time.Time) {
	f.app.clock = func() time.Time { return at }
}

func (f *httpFixture) organisation(id string) store.Organisation {
	f.t.Helper()
	var org store.Organisation
	if err := f.app.log.View(f.t.Context(), func(r store.Reader) error {
		var err error
		org, err = r.Organisation(id)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return org
}

// Any member can be the first to sign in. The public, permanent entry needs a
// decision and an administrator or a DNS record.
func TestRegistrationNeedsADecisionAndAuthority(t *testing.T) {
	var record string
	var failure error
	f := newServer(t, nil, Options{Resolver: resolverFunc(func(name string) ([]string, error) {
		if name != "_scopex.one.example.test." {
			t.Errorf("looked up %s", name)
		}
		return []string{"unrelated", record}, failure
	})})
	before := f.head()
	cookie, held := f.holdRegistration("member")
	if held.Admin || held.Provider != "fake" || !slices.Equal(held.Domains, []string{"one.example.test"}) ||
		len(held.Records) != 1 || held.Records[0] != (dnsRecord{"_scopex.one.example.test", "scopex-org=" + held.OrgID}) {
		t.Fatalf("unexpected registration %+v", held)
	}
	expect(t, f.call(http.MethodGet, "/v1/session", nil, nil, cookie), http.StatusUnauthorized)
	expectCode(t, f.confirmRegistration(cookie, authz.Token()), http.StatusForbidden, "csrf")
	expectCode(t, f.call(http.MethodPost, "/v1/login/registration", nil,
		map[string]string{"X-CSRF-Token": held.CSRF, "Origin": "https://attacker.test"}, cookie), http.StatusForbidden, "csrf")
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusForbidden, "registration_requires_admin")
	record = "scopex-org=" + stableID("org", "another")
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusForbidden, "registration_requires_admin")
	failure = &net.DNSError{Err: "no such host", IsNotFound: true}
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusForbidden, "registration_requires_admin")
	failure = &net.DNSError{Err: "server failure", IsTemporary: true}
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusServiceUnavailable, "dns_unavailable")
	if f.head().Checkpoint != before.Checkpoint {
		t.Fatal("a registration without authority reached the log")
	}

	record, failure = held.Records[0].Value, nil
	w := f.confirmRegistration(cookie, held.CSRF)
	expect(t, w, http.StatusNoContent)
	expect(t, f.call(http.MethodGet, "/v1/session", nil, nil, namedCookie(t, w, sessionCookie)), http.StatusOK)
	if f.head().Size != before.Size+1 {
		t.Fatal("the confirmed registration is not in the log")
	}
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusUnauthorized, "registration_expired")

	// Only the digest of the ID token is kept.
	f.idp.mu.Lock()
	token := []byte(f.idp.evidence["member"])
	f.idp.mu.Unlock()
	if org := f.organisation(held.OrgID); len(org.Evidence) != 0 || org.Entry.EvidenceDigest != canon.Sum(token) {
		t.Fatal("the ID token was stored, or its digest is wrong")
	}
	if strings.Contains(f.logs.String(), "one.example.test") {
		t.Fatal("the log names the domain")
	}
}

func TestRegistrationExpiresAndYieldsToAColleague(t *testing.T) {
	f := newServer(t, nil, Options{})
	cookie, held := f.holdRegistration("alice")
	start := time.Now().UTC()
	f.setClock(start.Add(registrationTTL + time.Minute))
	expectCode(t, f.call(http.MethodGet, "/v1/login/registration", nil, nil, cookie), http.StatusUnauthorized, "registration_expired")
	expectCode(t, f.confirmRegistration(cookie, held.CSRF), http.StatusUnauthorized, "registration_expired")

	f.setClock(start)
	cookie, held = f.holdRegistration("alice")
	amir := f.signInAs("amir")
	size := f.head().Size
	w := f.confirmRegistration(cookie, held.CSRF)
	expect(t, w, http.StatusNoContent)
	namedCookie(t, w, sessionCookie)
	if amir.org != held.OrgID || f.head().Size != size {
		t.Fatal("the organisation was registered twice")
	}
}

// A tenant can have more domains than its entry in the log.
func TestTenantWithSeveralDomains(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.signInAs("alice")
	size := f.head().Size
	if branch := f.signInAs("branch"); branch.org != alice.org {
		t.Fatal("two domains of one tenant gave two organisations")
	}
	if got := f.organisation(alice.org).Entry.Domains; f.head().Size != size || !slices.Equal(got, []string{"one.example.test"}) {
		t.Fatalf("a sign-in changed the registered domains to %v", got)
	}
	f.signInAs("other") // registers two.example.test
	expectCode(t, f.callback("branch-foreign-domain"), http.StatusForbidden, "forbidden")

	// A new organisation registers every verified domain that is free.
	for _, test := range []struct {
		id      oidc.Identity
		want    []string
		failure error
	}{
		{oidc.Identity{Domain: "a.example.test", Domains: []string{"a.example.test", "two.example.test", "b.example.test"}},
			[]string{"a.example.test", "b.example.test"}, nil},
		{oidc.Identity{Domain: "tenant.onmicrosoft.com", Domains: []string{"b.example.test"}}, []string{"b.example.test"}, nil},
		{oidc.Identity{Domain: "tenant.onmicrosoft.com"}, nil, errInitialDomain},
		{oidc.Identity{Domain: "tenant.onmicrosoft.com", Domains: []string{"two.example.test"}}, nil, errForbidden},
		{oidc.Identity{Domain: "two.example.test", Domains: []string{"two.example.test", "b.example.test"}}, nil, errForbidden},
	} {
		got, err := f.app.unregistered(t.Context(), "org-new", test.id)
		if !slices.Equal(got, test.want) || err != test.failure {
			t.Errorf("%s: %v, %v", test.id.Domain, got, err)
		}
	}
}

func TestSignInFailureNamesItsCause(t *testing.T) {
	f := newServer(t, nil, Options{})
	for _, test := range []struct {
		name, user, query string
		outage            int
		status            int
		code, logged      string
	}{
		{name: "provider down", user: "alice", outage: http.StatusInternalServerError,
			status: http.StatusServiceUnavailable, code: "provider_unavailable", logged: `"kind":"provider_unavailable"`},
		{name: "client secret refused", user: "alice", outage: http.StatusUnauthorized,
			status: http.StatusBadGateway, code: "provider_rejected_client", logged: `"kind":"client_rejected"`},
		{name: "token for another client", user: "wrong-audience",
			status: http.StatusUnauthorized, code: "login_failed", logged: `"kind":"token_invalid"`},
		{name: "consumer account", user: "consumer",
			status: http.StatusUnauthorized, code: "account_not_eligible", logged: `"kind":"account_not_eligible"`},
		{name: "cancelled at the provider", user: "alice", query: "&error=access_denied",
			status: http.StatusUnauthorized, code: "login_failed", logged: `"step":"access_denied"`},
		{name: "scope refused", user: "alice", query: "&error=invalid_scope",
			status: http.StatusBadGateway, code: "provider_rejected_client", logged: `"step":"invalid_scope"`},
		{name: "invented error", user: "alice", query: "&error=text-from-the-address-bar",
			status: http.StatusUnauthorized, code: "login_failed", logged: `"step":"other"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.idp.mu.Lock()
			f.idp.outage = test.outage
			f.idp.mu.Unlock()
			for _, accept := range []string{"", "text/html,application/xhtml+xml,*/*;q=0.8"} {
				f.logs.Reset()
				path, binder := f.startLogin(test.user)
				w := f.call(http.MethodGet, path+test.query, nil, map[string]string{"Accept": accept}, binder)
				if accept == "" {
					expectCode(t, w, test.status, test.code)
				} else {
					page := string(expect(t, w, test.status))
					if w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
						!strings.Contains(page, signInAdvice[test.code]) || !strings.Contains(page, w.Header().Get("X-Request-ID")) ||
						inlineCode.MatchString(page) {
						t.Fatalf("not a plain page: %s", page)
					}
				}
				logs := f.logs.String()
				if !strings.Contains(logs, `"provider":"fake"`) || !strings.Contains(logs, test.logged) ||
					!strings.Contains(logs, w.Header().Get("X-Request-ID")) {
					t.Fatalf("the log does not name the cause: %s", logs)
				}
				code, _, _ := strings.Cut(strings.TrimPrefix(path[strings.Index(path, "code="):], "code="), "&")
				if strings.Contains(logs, code) || strings.Contains(logs, "address-bar") || strings.Contains(logs, "example.test") {
					t.Fatal("the log holds data from the sign-in")
				}
			}
		})
	}
}

// A valid cookie works only with its own state and provider.
func TestLoginCookieIsBoundToStateAndProvider(t *testing.T) {
	f := newServer(t, func(c *Config) { c.Providers["second"] = c.Providers["fake"] }, Options{})
	path, binder := f.startLogin("alice")
	otherPath, _ := f.startLogin("alice")
	for name, uri := range map[string]string{
		"state of another sign-in": otherPath,
		"another provider":         strings.Replace(path, "/login/fake/", "/login/second/", 1),
	} {
		expectCode(t, f.call(http.MethodGet, uri, nil, nil, binder), http.StatusUnauthorized, "login_failed")
		f.idp.mu.Lock()
		exchanges := f.idp.exchanges
		f.idp.mu.Unlock()
		if exchanges != 0 {
			t.Fatalf("%s: the code was exchanged", name)
		}
	}
	expect(t, f.call(http.MethodGet, path, nil, nil, binder), http.StatusSeeOther)
}

// A database of an earlier build opens, its tester tokens have ended, and its
// stored ID tokens are gone.
func TestDatabaseOfAnEarlierBuild(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.signInAs("alice")
	key := f.addSigner(alice, generateSigner(t), "")
	tester := f.signUpWith("early", generateSigner(t))
	token := []byte("synthetic-identity-token")
	for _, statement := range []string{
		`DROP INDEX server_testers_by_fingerprint`, `DROP INDEX server_tokens_by_expiry`,
		`ALTER TABLE server_tokens DROP COLUMN expires`, `ALTER TABLE server_tokens DROP COLUMN last_used`,
		`ALTER TABLE server_testers DROP COLUMN fingerprint`,
		`ALTER TABLE server_tester_allows DROP COLUMN created_by`, `ALTER TABLE server_invitations DROP COLUMN created_by`,
		`ALTER TABLE server_policies DROP COLUMN changed`, `ALTER TABLE server_policies DROP COLUMN changed_by`,
		`ALTER TABLE server_policies DROP COLUMN confirmed_by`,
		`DROP TABLE server_policy_requests`, `DROP TABLE server_members`,
	} {
		f.exec(statement)
	}
	f.exec(`UPDATE organisations SET evidence=?`, token)
	app := f.app
	f.app = nil
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), f.config, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.app = app
	if org := f.organisation(alice.org); bytes.Contains(org.Evidence, token) || org.Entry.EvidenceDigest == (canon.Digest{}) {
		t.Fatal("the stored ID token was not deleted")
	}
	expect(t, f.tester(tester, http.MethodGet, "/v1/tester/tokens", nil), http.StatusUnauthorized)
	members := f.members(alice)
	if len(members) != 1 || members[0].Account != "" || len(members[0].Keys) != 1 || members[0].Keys[0].KeyID != key.KeyID {
		t.Fatalf("the known member is not listed: %+v", members)
	}
}

// Sessions live through the upgrade from a build without a member list. The role
// of the latest sign-in has to stand in that list, or an approval is accepted
// and never counts.
func TestMemberListOfAnEarlierBuildHasTheRole(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir := f.signInAs("alice"), f.signInAs("amir")
	// That build did not take the role from the older sessions of a person who
	// came back without it.
	demoted := f.signInAs("sara")
	f.signInAs("sara")
	f.exec(`UPDATE server_sessions SET admin=0 WHERE rowid=(SELECT max(rowid) FROM server_sessions)`)
	a, b := generateSigner(t), generateSigner(t)
	aKey, bKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, "")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	tester, _ := f.signup("upgrade")
	f.exec(`DROP TABLE server_members`)
	f.stop()
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	expectCode(t, f.org(demoted, http.MethodGet, "/v1/org/members", nil), http.StatusForbidden, "admin_role_required")
	id, raw := f.orgDraft(alice, tester)
	path := "/v1/org/drafts/" + id + "/sign"
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, b, bKey.KeyID, raw)), http.StatusOK)
}

// Deleting a stored ID token from its row leaves the copies that earlier writes
// left in the file, also when an earlier start was interrupted after that.
func TestStoredIdentityTokensLeaveTheFile(t *testing.T) {
	for name, row := range map[string][]byte{"stored": []byte("synthetic-identity-token"), "interrupted": {}} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			alice := f.signInAs("alice")
			// As an earlier build did, without overwriting what is freed.
			early, err := f.app.state.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range [][]byte{bytes.Repeat([]byte("synthetic-identity-token"), 1000), row} {
				if _, err := early.ExecContext(t.Context(), `PRAGMA secure_delete=OFF; UPDATE organisations SET evidence=?`, value); err != nil {
					t.Fatal(err)
				}
			}
			early.Close()
			holdsToken := func() bool {
				t.Helper()
				if err := f.app.Close(); err != nil {
					t.Fatal(err)
				}
				f.app = nil
				raw, err := os.ReadFile(f.config.Database)
				if err != nil {
					t.Fatal(err)
				}
				return bytes.Contains(raw, []byte("synthetic-identity-token"))
			}
			if !holdsToken() {
				t.Fatal("the fixture leaves no copy in the file")
			}
			app, err := New(t.Context(), f.config, f.opts)
			if err != nil {
				t.Fatal(err)
			}
			f.app = app
			if f.count(`SELECT count(*) FROM organisations WHERE evidence IS NOT NULL`) != 0 {
				t.Fatal("the row still holds a value")
			}
			expect(t, f.org(alice, http.MethodGet, "/v1/org/members", nil), http.StatusOK)
			if holdsToken() {
				t.Fatal("the database file still holds an ID token")
			}
		})
	}
}
