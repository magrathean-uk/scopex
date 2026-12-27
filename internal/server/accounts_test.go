package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func expectCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	body := decodeValue[map[string]string](t, expect(t, w, status))
	if body["error"] != code {
		t.Fatalf("error code %q, want %q", body["error"], code)
	}
}

func (f *httpFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.app.state.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *httpFixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.app.state.QueryRowContext(f.t.Context(), query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *httpFixture) revoke(c cookieHeader, private ed25519.PrivateKey, keyID, grantID string) {
	f.t.Helper()
	uri := "/v1/org/grants/" + grantID + "/revoke"
	options := decodeValue[signOptionsResponse](f.t, expect(f.t,
		f.org(c, http.MethodPost, uri+"/options", keySelection{keyID}), http.StatusOK))
	f.finishRevocation(c, private, keyID, grantID, options)
}

func (f *httpFixture) finishRevocation(c cookieHeader, private ed25519.PrivateKey, keyID, grantID string, options signOptionsResponse) {
	f.t.Helper()
	envelope, err := sig.Sign(keyID, private, sig.PurposeRevocation, options.Challenge)
	if err != nil {
		f.t.Fatal(err)
	}
	expect(f.t, f.org(c, http.MethodPost, "/v1/org/grants/"+grantID+"/revoke",
		signingRequest{Signature: envelope, Ceremony: options.CeremonyID}), http.StatusOK)
}

// A grant that reached the log stays readable and revocable when recording its
// publication failed, whether a sweep or a restart finds it first.
func TestUnrecordedPublicationIsReconciled(t *testing.T) {
	for _, way := range []string{"sweep", "restart"} {
		t.Run(way, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			alice, amir := f.login("alice"), f.login("amir")
			a, b := generateSigner(t), generateSigner(t)
			aKey, bKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, "")
			expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
			tester, _ := f.signup("unrecorded")
			raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
			id := decodeValue[grant.Grant](t, raw).GrantID
			path := "/v1/org/drafts/" + id + "/sign"
			expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)

			f.exec(`CREATE TRIGGER stop_recording BEFORE UPDATE OF published ON server_drafts
				BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
			expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, b, bKey.KeyID, raw)), http.StatusOK)
			f.exec(`DROP TRIGGER stop_recording`)
			if f.count(`SELECT count(*) FROM server_drafts WHERE id=? AND published=0`, id) != 1 ||
				f.count(`SELECT count(*) FROM server_approvals WHERE grant_id=?`, id) != 1 {
				t.Fatal("the publication was recorded")
			}
			// Fifteen days later.
			age := int64((15 * 24 * time.Hour).Seconds())
			f.exec(`UPDATE server_drafts SET created=created-?, expires=expires-?`, age, age)
			expect(t, f.org(alice, http.MethodGet, "/v1/grants/"+id, nil), http.StatusOK)

			if way == "sweep" {
				if err := f.app.sweep(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				app := f.app
				f.app = nil
				if err := app.Close(); err != nil {
					t.Fatal(err)
				}
				restarted, err := New(t.Context(), f.config, f.opts)
				if err != nil {
					t.Fatal(err)
				}
				f.app = restarted
			}
			if f.count(`SELECT count(*) FROM server_drafts WHERE id=? AND published=1`, id) != 1 ||
				f.count(`SELECT count(*) FROM server_approvals WHERE grant_id=?`, id) != 0 ||
				f.count(`SELECT count(*) FROM server_audit WHERE action='grant.issue.reconciled' AND resource=? AND org=?`, id, alice.org) != 1 {
				t.Fatal("the issued grant was not reconciled")
			}
			expect(t, f.org(alice, http.MethodGet, "/v1/grants/"+id+"/bundle", nil), http.StatusOK)
			f.revoke(alice, a, aKey.KeyID, id)
		})
	}
}

func (f *httpFixture) draftAs(tester testerHeader, org string) string {
	f.t.Helper()
	raw := expect(f.t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draftData(f.t, org, "")), http.StatusCreated)
	return decodeValue[grant.Grant](f.t, raw).GrantID
}

func TestDraftLimitsPerKeyAndForTesters(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	first, private := f.signup("first account")
	f.invite(alice, first)
	copyDraft := func(id, prefix string, n int) {
		f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
			INSERT INTO server_drafts(id,org,tester,canonical,signers,expires,expires_at,created)
			SELECT ?||n.i,d.org,d.tester,d.canonical,d.signers,d.expires,d.expires_at,d.created
			FROM server_drafts AS d, n WHERE d.id=?`, n, prefix, id)
	}
	copyDraft(f.draftAs(first, alice.org), "first-", maxDraftsPerTester-1)
	draft := draftData(t, alice.org, "")
	expectCode(t, f.tester(first, http.MethodPost, "/v1/tester/drafts", draft), http.StatusTooManyRequests, "quota_exceeded")

	// A second account with the same key shares the limit. Sign-up gives a key a
	// second account only if the first one is from before it asked for a proof.
	f.exec(`UPDATE server_testers SET fingerprint=NULL WHERE id=?`, first.TesterID)
	second := f.signUpWith("second account", private)
	if second.TesterID == first.TesterID || f.count(`SELECT count(*) FROM server_testers WHERE public_key=?`, []byte(private.Public().(ed25519.PublicKey))) != 2 {
		t.Fatal("the key does not have two accounts")
	}
	if n := f.count(`SELECT count(*) FROM server_drafts WHERE tester=?`, second.TesterID); n != 0 {
		t.Fatalf("the second account has %d drafts of its own", n)
	}
	expectCode(t, f.tester(second, http.MethodPost, "/v1/tester/drafts", draft), http.StatusTooManyRequests, "quota_exceeded")

	// Testers stop at their share of the queue; the organisation does not.
	third, _ := f.signup("third account")
	f.invite(alice, third)
	copyDraft("first-1", "more-", maxDraftsByTesters-maxDraftsPerTester-1)
	f.draftAs(third, alice.org)
	expectCode(t, f.tester(third, http.MethodPost, "/v1/tester/drafts", draft), http.StatusTooManyRequests, "quota_exceeded")
	expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", third.TesterID)), http.StatusCreated)

	// The organisation stops when its queue is full.
	fourth, _ := f.signup("fourth account")
	copyDraft("first-1", "last-", maxDraftsPerOrg-1-f.count(`SELECT count(*) FROM server_drafts WHERE published=0`))
	expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", fourth.TesterID)), http.StatusCreated)
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", fourth.TesterID)), http.StatusTooManyRequests, "quota_exceeded")
}

func TestDiscardDraftAndWithdrawApproval(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir, member, other := f.login("alice"), f.login("amir"), f.login("member"), f.login("other")
	a, b := generateSigner(t), generateSigner(t)
	aKey, bKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, "")
	f.addSigner(other, generateSigner(t), "")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	tester, _ := f.signup("discard")
	newDraft := func() (string, []byte) {
		raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
		return "/v1/org/drafts/" + decodeValue[grant.Grant](t, raw).GrantID, raw
	}
	path, raw := newDraft()
	expect(t, f.org(alice, http.MethodPost, path+"/sign", signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(amir, http.MethodDelete, path+"/approval", nil), http.StatusNotFound)
	expect(t, f.call(http.MethodDelete, path+"/approval", nil, nil, alice.cookie), http.StatusForbidden)
	expect(t, f.org(alice, http.MethodDelete, path+"/approval", nil), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodDelete, path+"/approval", nil), http.StatusNotFound)
	expect(t, f.org(amir, http.MethodPost, path+"/sign", signedGrant(t, b, bKey.KeyID, raw)), http.StatusAccepted)

	expect(t, f.call(http.MethodDelete, path, nil, nil, alice.cookie), http.StatusForbidden)
	expect(t, f.org(member, http.MethodDelete, path, nil), http.StatusForbidden)
	expect(t, f.org(other, http.MethodDelete, path, nil), http.StatusNotFound)
	expect(t, f.org(alice, http.MethodDelete, path, nil), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodPost, path+"/sign", signedGrant(t, a, aKey.KeyID, raw)), http.StatusNotFound)
	if n := f.count(`SELECT (SELECT count(*) FROM server_drafts)+(SELECT count(*) FROM server_approvals)`); n != 0 {
		t.Fatalf("%d rows left of the discarded draft", n)
	}
	if n := f.count(`SELECT count(*) FROM server_audit WHERE action IN ('grant.draft.discard','grant.sign.withdraw')`); n != 2 {
		t.Fatalf("%d audit rows, want 2", n)
	}

	// The log decides whether a grant is issued, not the flag.
	path, raw = newDraft()
	expect(t, f.org(alice, http.MethodPost, path+"/sign", signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(amir, http.MethodPost, path+"/sign", signedGrant(t, b, bKey.KeyID, raw)), http.StatusOK)
	f.exec(`UPDATE server_drafts SET published=0`)
	expect(t, f.org(alice, http.MethodDelete, path, nil), http.StatusConflict)
	expect(t, f.org(alice, http.MethodDelete, path+"/approval", nil), http.StatusConflict)
}

func TestRemovedTesterLosesOpenDrafts(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	removed, private := f.signup("removed")
	kept, _ := f.signup("kept")
	f.invite(x.org, removed)
	f.invite(x.org, kept)
	gone, stays := f.draftAs(removed, x.org.org), f.draftAs(kept, x.org.org)
	// An issued grant of the same tester whose publication was not recorded.
	f.exec(`UPDATE server_drafts SET published=0,tester=? WHERE id=?`, removed.TesterID, x.grant.GrantID)
	fingerprint, err := sig.KeyFingerprint(sig.Ed25519, private.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.org(x.org, http.MethodDelete, "/v1/org/testers/"+encodeURL(fingerprint[:]), nil), http.StatusNoContent)
	expect(t, f.org(x.org, http.MethodGet, "/v1/grants/"+gone, nil), http.StatusNotFound)
	expect(t, f.org(x.org, http.MethodGet, "/v1/grants/"+stays, nil), http.StatusOK)
	expect(t, f.org(x.org, http.MethodGet, "/v1/grants/"+x.grant.GrantID, nil), http.StatusOK)
}

func TestAdministratorKeyNeedsAdministratorSession(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	if x.key.Assurance != tlog.IDPAdmin {
		t.Fatal(x.key.Assurance)
	}
	raw := expect(t, f.org(x.org, http.MethodPost, "/v1/org/drafts", draftData(t, "", x.tester.TesterID)), http.StatusCreated)
	path := "/v1/org/drafts/" + decodeValue[grant.Grant](t, raw).GrantID + "/sign"
	before := f.head()
	demoted := f.login("alice-demoted")
	expectCode(t, f.org(demoted, http.MethodPost, path, signedGrant(t, x.private, x.key.KeyID, raw)), http.StatusForbidden, "admin_role_required")
	expectCode(t, f.org(demoted, http.MethodPost, path+"/options", keySelection{x.key.KeyID}), http.StatusForbidden, "admin_role_required")
	if f.head().Size != before.Size {
		t.Fatal("a refused approval changed the log")
	}
	f.revoke(demoted, x.private, x.key.KeyID, x.grant.GrantID)
}

func TestCeremonyFloodStaysWithItsPrincipal(t *testing.T) {
	f := newServer(t, nil, Options{})
	// Small tables: without a quota the flood would fill either of them.
	f.app.registrations = authz.NewExpiring[ceremony](16)
	f.app.ceremonies = authz.NewExpiring[ceremony](16)
	x := issueOne(t, f)
	uri := "/v1/org/grants/" + x.grant.GrantID + "/revoke/options"
	options := decodeValue[signOptionsResponse](t, expect(t, f.org(x.org, http.MethodPost, uri, keySelection{x.key.KeyID}), http.StatusOK))
	other := f.login("other")
	for range 50 {
		expect(t, f.org(other, http.MethodPost, "/v1/org/keys/webauthn/options", nil), http.StatusOK)
	}
	if n := f.app.registrations.Len(); n != ceremonyQuota {
		t.Fatalf("one principal holds %d registrations", n)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opt := decodeValue[registrationOption](t, expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/webauthn/options", nil), http.StatusOK))
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/webauthn",
		registration(t, opt, private, []byte("flood credential"), 0x45, fakeOrigin, "localhost")), http.StatusCreated)
	f.finishRevocation(x.org, x.private, x.key.KeyID, x.grant.GrantID, options)
}

func TestRevokedKeyIsNoSigner(t *testing.T) {
	f := newServer(t, nil, Options{})
	member := f.login("member")
	key := f.addSigner(member, generateSigner(t), "")
	expect(t, f.org(member, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated)
	expect(t, f.org(member, http.MethodPost, "/v1/org/keys/"+key.KeyID+"/revoke", nil), http.StatusOK)
	fingerprint := canon.Sum([]byte("synthetic tester key"))
	expect(t, f.org(member, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusForbidden)
	expect(t, f.org(member, http.MethodPost, "/v1/org/testers", map[string]any{"fingerprint": fingerprint[:]}), http.StatusForbidden)
	expect(t, f.org(member, http.MethodDelete, "/v1/org/testers/"+encodeURL(fingerprint[:]), nil), http.StatusForbidden)
}

func TestFailuresLeaveTheirClassInTheLog(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.app.mux.HandleFunc("GET /panic", func(http.ResponseWriter, *http.Request) {
		panic(errors.New("private details"))
	})
	expectCode(t, f.call(http.MethodGet, "/panic", nil, nil, nil), http.StatusInternalServerError, "internal_error")
	logs := f.logs.String()
	if !strings.Contains(logs, `"panic_type":"*errors.errorString"`) || !strings.Contains(logs, "TestFailuresLeaveTheirClassInTheLog") {
		t.Fatal("the panic left no type or stack")
	}

	base := f.app.log
	f.app.log = failingViewStore{base}
	expectCode(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusServiceUnavailable, "not_ready")
	if !strings.Contains(f.logs.String(), `"check":"log_head"`) {
		t.Fatal("the failed log check is not named")
	}
	f.app.log = base

	// A session that cannot be read is a server error, not a missing session.
	if err := f.app.state.Close(); err != nil {
		t.Fatal(err)
	}
	expectCode(t, f.org(alice, http.MethodGet, "/v1/session", nil), http.StatusInternalServerError, "internal_error")
	expectCode(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusServiceUnavailable, "not_ready")
	logs = f.logs.String()
	if !strings.Contains(logs, `"operation":"GET /v1/session"`) || !strings.Contains(logs, `"check":"state_database"`) {
		t.Fatal("the failures left no class")
	}
	if strings.Contains(logs, "private details") {
		t.Fatal("the log holds the text of an error")
	}
}

type failingViewStore struct{ store.Store }

func (failingViewStore) View(context.Context, func(store.Reader) error) error {
	return errors.New("test read failure containing private details")
}

func TestInitialEntraDomainIsNotRegistered(t *testing.T) {
	f := newServer(t, nil, Options{})
	before := f.head()
	path, binder := f.startLogin("cloud-only")
	expectCode(t, f.call(http.MethodGet, path, nil, nil, binder), http.StatusForbidden, "company_domain_required")
	if f.head().Size != before.Size {
		t.Fatal("a refused registration reached the log")
	}

	// An organisation registered earlier can still sign in.
	evidence := []byte("synthetic evidence")
	entry := tlog.Entry{Type: tlog.OrgRegister, OrgID: stableID("org", "fake", f.idp.server.URL, "team-c"),
		Domains: []string{"example.onmicrosoft.com"}, Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(evidence)}
	if err := f.app.appendLog(t.Context(), func(w store.Writer) error {
		_, err := w.RegisterOrg(entry, evidence)
		return err
	}, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.login("cloud-only"); got.org != entry.OrgID {
		t.Fatal("signed in to another organisation")
	}
}

type resolverFunc func(string) ([]string, error)

func (fn resolverFunc) LookupTXT(_ context.Context, name string) ([]string, error) { return fn(name) }

func TestDNSProofAtEnrolment(t *testing.T) {
	var records []string
	var failure error
	f := newServer(t, nil, Options{Resolver: resolverFunc(func(name string) ([]string, error) {
		if name != "_scopex.one.example.test." {
			t.Error("looked up a domain of another organisation")
		}
		return records, failure
	})})
	member := f.login("member")
	f.login("other") // registers two.example.test
	wrong := canon.Sum([]byte("another key"))
	for _, test := range []struct {
		name, domain string
		record       func(fingerprint string) []string
		failure      error
		status       int
		code         string
	}{
		{name: "wrong fingerprint", record: func(string) []string {
			return []string{verify.DNSKeyRecordPrefix + base64.StdEncoding.EncodeToString(wrong[:])}
		}, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "empty answer", status: http.StatusBadRequest, code: "invalid_request"},
		{name: "no such host", failure: &net.DNSError{Err: "no such host", IsNotFound: true},
			status: http.StatusBadRequest, code: "invalid_request"},
		{name: "resolver error", failure: &net.DNSError{Err: "server failure", Name: "_scopex.one.example.test.", IsTemporary: true},
			status: http.StatusServiceUnavailable, code: "dns_unavailable"},
		{name: "resolver timeout", failure: &net.DNSError{Err: "i/o timeout", IsTimeout: true, IsTemporary: true},
			status: http.StatusServiceUnavailable, code: "dns_unavailable"},
		{name: "domain of another organisation", domain: "two.example.test", record: func(fingerprint string) []string {
			return []string{fingerprint}
		}, status: http.StatusNotFound, code: "not_found"},
		{name: "bare record", record: func(fingerprint string) []string {
			return []string{"unrelated", " " + fingerprint + " "}
		}, status: http.StatusCreated},
		{name: "prefixed record", record: func(fingerprint string) []string {
			return []string{verify.DNSKeyRecordPrefix + fingerprint}
		}, status: http.StatusCreated},
	} {
		t.Run(test.name, func(t *testing.T) {
			private := generateSigner(t)
			fingerprint := canon.Sum(private.Public().(ed25519.PublicKey))
			records, failure = nil, test.failure
			if test.record != nil {
				records = test.record(base64.StdEncoding.EncodeToString(fingerprint[:]))
			}
			domain := test.domain
			if domain == "" {
				domain = "one.example.test"
			}
			before := f.head()
			w := f.enrol(member, private, domain)
			if test.status == http.StatusCreated {
				if key := decodeValue[listedKey](t, expect(t, w, test.status)); key.Assurance != tlog.SignerDomainControl {
					t.Fatal(key.Assurance)
				}
				return
			}
			expectCode(t, w, test.status, test.code)
			if f.head().Size != before.Size {
				t.Fatal("a refused key reached the log")
			}
		})
	}
	logs := f.logs.String()
	if strings.Contains(logs, "one.example.test") {
		t.Fatal("the log names the domain")
	}
	for _, state := range []string{"live", "deadline"} {
		if !strings.Contains(logs, `"error_type":"*net.DNSError","context":"`+state+`"`) {
			t.Fatalf("the failed lookup is not logged as %q", state)
		}
	}
}

func TestPresenterChecksHaveTheirOwnBudget(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	uri := "/v1/grants/" + x.grant.GrantID + "/presenters"
	issued := decodeValue[struct {
		issuedToken
		ExpiresAt time.Time `json:"expires_at"`
	}](t, expect(t, f.tester(x.tester, http.MethodPost, uri, nil), http.StatusCreated))
	f.app.accountRate = authz.NewLimiter(1, 100)
	check := map[string]string{"grant_id": x.grant.GrantID, "presenter_token": issued.Token, "target": "portal.one.example.test"}
	expect(t, f.call(http.MethodPost, "/v1/verify", check, nil, nil), http.StatusOK)
	expect(t, f.call(http.MethodPost, "/v1/verify", check, nil, nil), http.StatusTooManyRequests)
	expect(t, f.tester(x.tester, http.MethodDelete, uri+"/"+issued.ID, nil), http.StatusNoContent)
}

func TestColleaguesKeyIsRefused(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir, member := f.login("alice"), f.login("amir"), f.login("member")
	first, second := generateSigner(t), generateSigner(t)
	firstKey, secondKey := f.addSigner(alice, first, ""), f.addSigner(alice, second, "")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	tester, _ := f.signup("two people")
	raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
	path := "/v1/org/drafts/" + decodeValue[grant.Grant](t, raw).GrantID + "/sign"
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, first, firstKey.KeyID, raw)), http.StatusAccepted)
	before := f.head()
	expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, second, secondKey.KeyID, raw)), http.StatusNotFound)
	expect(t, f.org(member, http.MethodPost, "/v1/org/keys/"+secondKey.KeyID+"/revoke", nil), http.StatusNotFound)
	expectCode(t, f.enrol(amir, second, ""), http.StatusConflict, "conflict")
	if f.head().Checkpoint != before.Checkpoint {
		t.Fatal("a colleague's key published a checkpoint")
	}
}

func TestDeletedTesterToken(t *testing.T) {
	f := newServer(t, nil, Options{})
	tester, _ := f.signup("token owner")
	stranger, _ := f.signup("stranger")
	extra := decodeValue[issuedToken](t, expect(t, f.tester(tester, http.MethodPost, "/v1/tester/tokens", nil), http.StatusCreated))
	x := issueOne(t, f)
	f.exec(`UPDATE server_drafts SET tester=?`, tester.TesterID)
	read := func(token issuedToken) *httptest.ResponseRecorder {
		return f.tester(testerHeader{issuedToken: token}, http.MethodGet, "/v1/grants/"+x.grant.GrantID, nil)
	}
	expect(t, f.tester(stranger, http.MethodDelete, "/v1/tester/tokens/"+extra.ID, nil), http.StatusNotFound)
	expect(t, read(extra), http.StatusOK)
	expect(t, f.tester(tester, http.MethodDelete, "/v1/tester/tokens/"+extra.ID, nil), http.StatusNoContent)
	expect(t, read(extra), http.StatusUnauthorized)
	expect(t, read(tester.issuedToken), http.StatusOK)
}

// The drafts that a tester made under a key must not stop the organisation from
// drafting for that tester.
func TestDraftsOfTheTesterDoNotBlockTheOrganisation(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	genuine, private := f.signup("genuine tester")
	f.invite(alice, genuine)
	second := f.signUpWith("second account", private)
	draft := draftData(t, alice.org, "")
	for range maxDraftsPerTester {
		expect(t, f.tester(second, http.MethodPost, "/v1/tester/drafts", draft), http.StatusCreated)
	}
	expectCode(t, f.tester(second, http.MethodPost, "/v1/tester/drafts", draft), http.StatusTooManyRequests, "quota_exceeded")
	expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", genuine.TesterID)), http.StatusCreated)
}
