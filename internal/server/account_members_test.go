package server

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
)

func (f *httpFixture) members(c cookieHeader) []member {
	f.t.Helper()
	page := decodeValue[struct {
		Members []member `json:"members"`
		Cursor  int64    `json:"next_cursor"`
		More    bool     `json:"has_more"`
	}](f.t, expect(f.t, f.org(c, http.MethodGet, "/v1/org/members", nil), http.StatusOK))
	return page.Members
}

func (f *httpFixture) memberNamed(c cookieHeader, account string) member {
	f.t.Helper()
	for _, m := range f.members(c) {
		if m.Account == account {
			return m
		}
	}
	f.t.Fatalf("no member %s", account)
	return member{}
}

func TestAdministratorEndsAMembersAccess(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member, other := f.signInAs("alice"), f.signInAs("member"), f.signInAs("other")
	key := f.addSigner(member, generateSigner(t), "")
	expect(t, f.org(member, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated)
	expectCode(t, f.org(member, http.MethodGet, "/v1/org/members", nil), http.StatusForbidden, "admin_role_required")
	target := f.memberNamed(alice, "member@one.example.test")
	if target.Admin || target.Sessions != 1 || target.Blocked || target.LastSignIn.IsZero() ||
		len(target.Keys) != 1 || target.Keys[0] != (memberKey{key.KeyID, false}) {
		t.Fatalf("unexpected member %+v", target)
	}
	self := f.memberNamed(alice, "alice@one.example.test")
	path := "/v1/org/members/" + target.Principal
	expect(t, f.org(other, http.MethodPost, path+"/sessions/end", nil), http.StatusNotFound)
	expect(t, f.org(member, http.MethodPost, "/v1/org/members/"+self.Principal+"/sessions/end", nil), http.StatusForbidden)
	expect(t, f.org(alice, http.MethodPost, "/v1/org/members/"+self.Principal+"/sessions/end", nil), http.StatusConflict)
	expect(t, f.call(http.MethodPost, path+"/sessions/end", nil, nil, alice.cookie), http.StatusForbidden)
	expect(t, f.org(alice, http.MethodDelete, path+"/block", nil), http.StatusNotFound)

	expect(t, f.org(alice, http.MethodPost, path+"/sessions/end", nil), http.StatusNoContent)
	expect(t, f.org(member, http.MethodGet, "/v1/session", nil), http.StatusUnauthorized)
	expect(t, f.org(member, http.MethodPost, "/v1/org/keys/ed25519",
		map[string]any{"public_key": []byte(generateSigner(t).Public().(ed25519.PublicKey))}), http.StatusUnauthorized)
	expectCode(t, f.callback("member"), http.StatusForbidden, "account_blocked")
	if got := f.memberNamed(alice, "member@one.example.test"); !got.Blocked || got.Sessions != 0 {
		t.Fatalf("unexpected blocked member %+v", got)
	}
	if f.count(`SELECT count(*) FROM server_invitations`) != 0 {
		t.Fatal("an invitation of the blocked member is still open")
	}

	expect(t, f.org(alice, http.MethodDelete, path+"/block", nil), http.StatusNoContent)
	f.signInAs("member")
}

func TestMemberSignsOutEverywhere(t *testing.T) {
	f := newServer(t, nil, Options{})
	first, second, amir := f.signInAs("alice"), f.signInAs("alice"), f.signInAs("amir")
	expect(t, f.org(first, http.MethodPost, "/v1/session/end-all", nil), http.StatusNoContent)
	expect(t, f.org(first, http.MethodGet, "/v1/session", nil), http.StatusUnauthorized)
	expect(t, f.org(second, http.MethodGet, "/v1/session", nil), http.StatusUnauthorized)
	expect(t, f.org(amir, http.MethodGet, "/v1/session", nil), http.StatusOK)
}

type policyView struct {
	Signers int            `json:"minimum_signers"`
	Pending *policyRequest `json:"pending"`
	Last    *policyChange  `json:"last_change"`
}

func (f *httpFixture) policy(c cookieHeader) policyView {
	f.t.Helper()
	return decodeValue[policyView](f.t, expect(f.t, f.org(c, http.MethodGet, "/v1/org/policy", nil), http.StatusOK))
}

// One administrator cannot switch the two-signer rule off, issue a grant alone
// and switch it on again.
func TestLoweringTheSignersNeedsASecondAdministrator(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir, member := f.signInAs("alice"), f.signInAs("amir"), f.signInAs("member")
	f.addSigner(alice, generateSigner(t), "")
	put := func(c cookieHeader, signers, status int) {
		t.Helper()
		expect(t, f.org(c, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": signers}), status)
	}
	if got := f.policy(member); got.Signers != 1 || got.Pending != nil || got.Last != nil {
		t.Fatalf("unexpected first policy %+v", got)
	}
	put(alice, 2, http.StatusNoContent)
	put(alice, 1, http.StatusAccepted)
	put(alice, 1, http.StatusAccepted) // asking twice is not a second person
	put(member, 1, http.StatusForbidden)
	expectCode(t, f.org(amir, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 1}),
		http.StatusForbidden, "signer_key_required")
	got := f.policy(member)
	if got.Signers != 2 || got.Pending == nil || got.Pending.Signers != 1 || got.Pending.RequestedBy != "alice@one.example.test" ||
		got.Last == nil || got.Last.Signers != 2 || got.Last.By != "alice@one.example.test" {
		t.Fatalf("unexpected policy %+v", got)
	}
	tester := f.signUpWith("policy tester", generateSigner(t))
	draft := func() int {
		t.Helper()
		raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
		var signers int
		if err := f.app.state.QueryRowContext(t.Context(), `SELECT signers FROM server_drafts WHERE id=?`,
			decodeValue[grant.Grant](t, raw).GrantID).Scan(&signers); err != nil {
			t.Fatal(err)
		}
		return signers
	}
	if draft() != 2 {
		t.Fatal("the unconfirmed change already applies")
	}

	// The present value withdraws the request.
	put(amir, 2, http.StatusNoContent)
	if f.policy(alice).Pending != nil {
		t.Fatal("the request was not withdrawn")
	}

	// A request ends after a day, and with the access of the person who made it.
	put(alice, 1, http.StatusAccepted)
	f.exec(`UPDATE server_policy_requests SET expires=expires-?`, int64(policyConfirmTTL.Seconds())+1)
	if f.policy(alice).Pending != nil {
		t.Fatal("an old request is still open")
	}
	put(amir, 1, http.StatusAccepted)
	target := f.memberNamed(alice, "amir@one.example.test")
	expect(t, f.org(alice, http.MethodPost, "/v1/org/members/"+target.Principal+"/sessions/end", nil), http.StatusNoContent)
	if f.policy(alice).Pending != nil {
		t.Fatal("the request of a blocked administrator is still open")
	}
	expect(t, f.org(alice, http.MethodDelete, "/v1/org/members/"+target.Principal+"/block", nil), http.StatusNoContent)

	amir = f.signInAs("amir")
	put(amir, 1, http.StatusAccepted)
	put(alice, 1, http.StatusNoContent)
	if got := f.policy(member); got.Signers != 1 || got.Pending != nil || got.Last == nil ||
		got.Last.By != "amir@one.example.test" || got.Last.ConfirmedBy != "alice@one.example.test" {
		t.Fatalf("unexpected policy %+v", got)
	}
	if draft() != 1 {
		t.Fatal("the confirmed change does not apply")
	}
}

func TestPolicyChangeNeedsARecentSignIn(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Now().UTC().Truncate(time.Second)
	f.setClock(start)
	alice := f.signInAs("alice")
	f.setClock(start.Add(recentSignInAge + time.Second))
	body := map[string]int{"minimum_signers": 2}
	expectCode(t, f.org(alice, http.MethodPut, "/v1/org/policy", body), http.StatusForbidden, "recent_sign_in_required")
	expect(t, f.org(alice, http.MethodGet, "/v1/org/policy", nil), http.StatusOK)
	f.setClock(start.Add(recentSignInAge))
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", body), http.StatusNoContent)
}

// The first of the two administrators has to hold the role still.
func TestPolicyRequestEndsWithTheRole(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir := f.signInAs("alice"), f.signInAs("amir")
	f.addSigner(amir, generateSigner(t), "")
	lower := map[string]int{"minimum_signers": 1}
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", lower), http.StatusAccepted)
	f.signInAs("alice-demoted")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", lower), http.StatusForbidden) // the older session
	expect(t, f.org(amir, http.MethodPut, "/v1/org/policy", lower), http.StatusAccepted)
	if got := f.policy(amir); got.Signers != 2 || got.Pending == nil || got.Pending.RequestedBy != "amir@one.example.test" {
		t.Fatalf("unexpected policy %+v", got)
	}
}

// waitingChanges counts the goroutines inside lockChange. A route enters it
// after it has authenticated the request, and stays there while a test holds
// the lock.
func waitingChanges() int {
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		if n < len(stacks) {
			return bytes.Count(stacks[:n], []byte("(*Server).lockChange("))
		}
		stacks = make([]byte, 2*len(stacks))
	}
}

// A request is authenticated when its headers arrive. If the session or token
// ends before the change is made, the change must not happen. The routes come
// from the source, so that a new one cannot be left out.
func TestNoChangeAfterAccessEnded(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.signInAs("alice")
	tester := f.signUpWith("late", generateSigner(t))
	digest := make([]byte, 32)
	signature := signingRequest{Signature: sig.Envelope{KeyID: "key-x", Alg: sig.Ed25519, Signature: digest}}
	bodies := map[string]any{
		"PUT /v1/org/policy":                 map[string]int{"minimum_signers": 2},
		"POST /v1/org/testers":               map[string]any{"fingerprint": digest},
		"POST /v1/tester/invitations":        map[string]string{"invitation_code": authz.Token()},
		"POST /v1/org/keys/ed25519":          map[string]any{"public_key": []byte(generateSigner(t).Public().(ed25519.PublicKey))},
		"POST /v1/org/keys/webauthn":         map[string]string{"ceremony_id": authz.Token()},
		"POST /v1/org/drafts":                draftData(t, "", tester.TesterID),
		"POST /v1/tester/drafts":             draftData(t, alice.org, ""),
		"POST /v1/org/drafts/{grant}/sign":   signature,
		"POST /v1/org/grants/{grant}/revoke": signature,
	}
	// These store nothing.
	exempt := map[string]bool{
		"POST /v1/org/keys/ed25519/options":          true,
		"POST /v1/org/keys/webauthn/options":         true,
		"POST /v1/org/drafts/{grant}/sign/options":   true,
		"POST /v1/org/grants/{grant}/revoke/options": true,
	}
	fill := strings.NewReplacer("{principal}", "principal-x", "{id}", encodeURL(digest[:invitationIDSize]),
		"{fingerprint}", encodeURL(digest), "{key}", "key-x", "{grant}", strings.Repeat("A", 26), "{token_id}", "token-x")
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	type request struct {
		route, caller string
		answer        *httptest.ResponseRecorder
	}
	var requests []*request
	for _, file := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`HandleFunc\("((?:POST|PUT|PATCH|DELETE) [^"]+)", (withoutBody\()?s\.(org|tester|owner)Route`).
			FindAllStringSubmatch(string(source), -1) {
			route, bodiless, caller := m[1], m[2] != "", m[3]
			if exempt[route] {
				continue
			}
			if !bodiless && bodies[route] == nil {
				t.Errorf("%s has no body in this test", route)
			}
			if caller != "tester" {
				requests = append(requests, &request{route: route, caller: "org"})
			}
			if caller != "org" {
				requests = append(requests, &request{route: route, caller: "tester"})
			}
		}
	}
	if len(requests) < 20 {
		t.Fatalf("found only %d changing routes", len(requests))
	}

	size, audited := f.head().Size, f.count(`SELECT count(*) FROM server_audit`)
	f.app.writes.Lock()
	var done sync.WaitGroup
	for _, x := range requests {
		done.Go(func() {
			method, path, _ := strings.Cut(fill.Replace(x.route), " ")
			if x.caller == "org" {
				x.answer = f.org(alice, method, path, bodies[x.route])
			} else {
				x.answer = f.tester(tester, method, path, bodies[x.route])
			}
		})
	}
	waitUntil(t, "every request to be authenticated and to wait for the lock", func() bool {
		return waitingChanges() == len(requests)
	})
	f.exec(`DELETE FROM server_sessions`)
	f.exec(`DELETE FROM server_tokens`)
	f.app.writes.Unlock()
	done.Wait()
	for _, x := range requests {
		if x.answer.Code != http.StatusUnauthorized {
			t.Errorf("%s as %s: HTTP %d %s", x.route, x.caller, x.answer.Code, x.answer.Body)
		}
	}
	if f.head().Size != size || f.count(`SELECT count(*) FROM server_audit`) != audited {
		t.Error("a request changed something after the access had ended")
	}
}

func TestMembersArePaged(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.signInAs("alice")
	f.signInAs("amir")
	f.signInAs("member")
	seen, cursor, more := 0, int64(0), true
	for range 3 {
		page := decodeValue[struct {
			Members []member `json:"members"`
			Cursor  int64    `json:"next_cursor"`
			More    bool     `json:"has_more"`
		}](t, expect(t, f.org(alice, http.MethodGet, fmt.Sprintf("/v1/org/members?cursor=%d&limit=1", cursor), nil), http.StatusOK))
		seen, cursor, more = seen+len(page.Members), page.Cursor, page.More
	}
	if seen != 3 || more {
		t.Fatalf("%d members, more=%t", seen, more)
	}
}

// A signature given before a member was blocked must not complete a grant.
func TestBlockTakesBackPendingApprovals(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir := f.login("alice"), f.login("amir")
	aPrivate, bPrivate := generateSigner(t), generateSigner(t)
	aKey, bKey := f.addSigner(alice, aPrivate, ""), f.addSigner(amir, bPrivate, "")
	tester, _ := f.signup("x")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	raw := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)), http.StatusCreated)
	path := "/v1/org/drafts/" + decodeValue[grant.Grant](t, raw).GrantID + "/sign"
	expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, bPrivate, bKey.KeyID, raw)), http.StatusAccepted)
	principal := ""
	for _, m := range f.members(alice) {
		for _, key := range m.Keys {
			if key.KeyID == bKey.KeyID {
				principal = m.Principal
			}
		}
	}
	expect(t, f.org(alice, http.MethodPost, "/v1/org/members/"+principal+"/sessions/end", nil), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, aPrivate, aKey.KeyID, raw)), http.StatusAccepted)
}
