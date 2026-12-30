package server

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/sig"
)

// The public key of a tester stands in every grant, so knowing it must not be
// enough to sign up with it.
func TestSignUpNeedsProofOfTheKey(t *testing.T) {
	f := newServer(t, nil, Options{})
	f.app.signupRate = authz.NewLimiter(100, 100)
	private, stranger := generateSigner(t), generateSigner(t)
	public := private.Public().(ed25519.PublicKey)
	refused := func(name string, input signupRequest) {
		t.Helper()
		w := f.call(http.MethodPost, "/v1/testers", input, nil, nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: HTTP %d", name, w.Code)
		}
		expectCode(t, w, http.StatusBadRequest, "key_proof_invalid")
	}
	refused("no proof", signupRequest{Name: "x", PublicKey: public})
	input := f.signupChallenge().answer("x", stranger)
	input.PublicKey = public
	refused("signature of another key", input)
	challenge := f.signupChallenge()
	challenge.Nonce = make([]byte, 32)
	refused("invented nonce", challenge.answer("x", private))
	challenge = f.signupChallenge()
	challenge.Origin = "https://attacker.test"
	refused("proof for another server", challenge.answer("x", private))
	input = f.signupChallenge().answer("x", private)
	input.Signature = ed25519.Sign(private, input.Nonce)
	refused("bare nonce signed", input)
	start := time.Now().UTC()
	f.setClock(start)
	input = f.signupChallenge().answer("x", private)
	f.setClock(start.Add(challengeTTL))
	refused("old nonce", input)
	if n := f.count(`SELECT count(*) FROM server_testers`); n != 0 {
		t.Fatalf("%d accounts without proof", n)
	}

	input = f.signupChallenge().answer("x", private)
	expect(t, f.call(http.MethodPost, "/v1/testers", input, nil, nil), http.StatusCreated)
	refused("nonce used twice", input)
	if n := f.app.nonces.Len(); n != 0 {
		t.Fatal("sign-up uses the nonces of verification")
	}
	hidden := f.signupChallenge().answer("Tester\u200b", private)
	expectCode(t, f.call(http.MethodPost, "/v1/testers", hidden, nil, nil), http.StatusBadRequest, "invalid_request")
}

type tokenList struct {
	Tokens []testerToken `json:"tokens"`
}

func TestTesterSeesAndEndsOtherTokens(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Now().UTC().Truncate(time.Second)
	f.setClock(start)
	tester := f.signUpWith("token owner", generateSigner(t))
	stranger := f.signUpWith("stranger", generateSigner(t))
	hidden := decodeValue[issuedToken](t, expect(t, f.tester(tester, http.MethodPost, "/v1/tester/tokens", nil), http.StatusCreated))
	list := func(token issuedToken) []testerToken {
		t.Helper()
		return decodeValue[tokenList](t, expect(t,
			f.tester(testerHeader{issuedToken: token}, http.MethodGet, "/v1/tester/tokens", nil), http.StatusOK)).Tokens
	}
	got := list(tester.issuedToken)
	if len(got) != 2 || got[0].ID != tester.ID || !got[0].Current || got[0].LastUsed != start.Format(time.DateOnly) ||
		got[1].ID != hidden.ID || got[1].Current || got[1].LastUsed != "" || got[1].CreatedAt == "" ||
		!got[1].ExpiresAt.Equal(start.Add(testerTokenTTL)) || !hidden.ExpiresAt.Equal(got[1].ExpiresAt) {
		t.Fatalf("unexpected tokens %+v", got)
	}
	expect(t, f.tester(tester, http.MethodPost, "/v1/tester/tokens/revoke-others", nil), http.StatusNoContent)
	expect(t, f.tester(testerHeader{issuedToken: hidden}, http.MethodGet, "/v1/tester/tokens", nil), http.StatusUnauthorized)
	if len(list(tester.issuedToken)) != 1 || len(list(stranger.issuedToken)) != 1 {
		t.Fatal("the wrong tokens were revoked")
	}

	// One token is ended by its ID, and only by its own account.
	extra := decodeValue[issuedToken](t, expect(t, f.tester(tester, http.MethodPost, "/v1/tester/tokens", nil), http.StatusCreated))
	expect(t, f.tester(stranger, http.MethodDelete, "/v1/tester/tokens/"+extra.ID, nil), http.StatusNotFound)
	expect(t, f.tester(tester, http.MethodDelete, "/v1/tester/tokens/"+extra.ID, nil), http.StatusNoContent)
	expect(t, f.tester(testerHeader{issuedToken: extra}, http.MethodGet, "/v1/tester/tokens", nil), http.StatusUnauthorized)
	if len(list(tester.issuedToken)) != 1 {
		t.Fatal("another token of the account ended too")
	}
}

func TestOrganisationSeesInvitationsAndTesters(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member, other := f.signInAs("alice"), f.signInAs("member"), f.signInAs("other")
	f.addSigner(alice, generateSigner(t), "")
	for _, path := range []string{"/v1/org/testers", "/v1/org/testers/invitations"} {
		expect(t, f.org(member, http.MethodGet, path, nil), http.StatusForbidden)
	}
	type created struct {
		ID        string    `json:"invitation_id"`
		Code      string    `json:"invitation_code"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	create := func() created {
		t.Helper()
		return decodeValue[created](t, expect(t, f.org(alice, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated))
	}
	open := func(c cookieHeader) []openInvitation {
		t.Helper()
		return decodeValue[struct {
			Invitations []openInvitation `json:"invitations"`
		}](t, expect(t, f.org(c, http.MethodGet, "/v1/org/testers/invitations", nil), http.StatusOK)).Invitations
	}
	private := generateSigner(t)
	tester := f.signUpWith("Invited Team", private)
	redeem := func(code string, status int) string {
		t.Helper()
		w := f.tester(tester, http.MethodPost, "/v1/tester/invitations", map[string]string{"invitation_code": code})
		expect(t, w, status)
		return w.Header().Get("X-Request-ID")
	}

	lost, used := create(), create()
	list := open(alice)
	if len(list) != 2 || list[0].By != "alice@one.example.test" || !list[0].ExpiresAt.Equal(lost.ExpiresAt) || len(open(other)) != 0 {
		t.Fatalf("unexpected invitations %+v", list)
	}
	path := "/v1/org/testers/invitations/" + lost.ID
	expect(t, f.org(other, http.MethodDelete, path, nil), http.StatusNotFound)
	expect(t, f.org(member, http.MethodDelete, path, nil), http.StatusForbidden)
	expect(t, f.org(alice, http.MethodDelete, "/v1/org/testers/invitations/short", nil), http.StatusBadRequest)
	expect(t, f.org(alice, http.MethodDelete, path, nil), http.StatusNoContent)
	redeem(lost.Code, http.StatusNotFound)
	request := redeem(used.Code, http.StatusOK)
	if len(open(alice)) != 0 {
		t.Fatal("a closed invitation is still listed")
	}

	// The audit trail links the member, the invitation and the tester's key.
	fingerprint, err := sig.KeyFingerprint(sig.Ed25519, private.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM server_audit WHERE action='tester.invitation.create' AND resource=? AND org=?`, used.ID, alice.org) != 1 ||
		f.count(`SELECT count(*) FROM server_audit WHERE action='tester.invitation.redeem' AND resource=? AND org=? AND actor=? AND request_id=?`,
			used.ID, alice.org, tester.TesterID, request) != 1 ||
		f.count(`SELECT count(*) FROM server_audit WHERE action='tester.allow' AND resource=? AND request_id=?`,
			encodeURL(fingerprint[:]), request) != 1 {
		t.Fatal("the audit trail does not link the invitation and the tester")
	}

	testers := decodeValue[struct {
		Testers []allowedTester `json:"testers"`
	}](t, expect(t, f.org(alice, http.MethodGet, "/v1/org/testers", nil), http.StatusOK)).Testers
	if len(testers) != 1 || !bytes.Equal(testers[0].Fingerprint, fingerprint[:]) || testers[0].Name != "Invited Team" ||
		testers[0].By != "alice@one.example.test" || testers[0].CreatedAt == "" {
		t.Fatalf("unexpected testers %+v", testers)
	}
}

// Each credential works until just before its limit and not at it.
func TestCredentialsEndByTime(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Now().UTC().Truncate(time.Second)
	f.setClock(start)
	x := issueOne(t, f)
	presenter := decodeValue[issuedToken](t, expect(t,
		f.tester(x.tester, http.MethodPost, "/v1/grants/"+x.grant.GrantID+"/presenters", nil), http.StatusCreated))
	invite := func() string {
		t.Helper()
		return decodeValue[struct {
			ID        string    `json:"invitation_id"`
			Code      string    `json:"invitation_code"`
			ExpiresAt time.Time `json:"expires_at"`
		}](t, expect(t, f.org(x.org, http.MethodPost, "/v1/org/testers/invitations", nil), http.StatusCreated)).Code
	}
	early, late := invite(), invite()
	redeem := func(code string) int {
		return f.tester(x.tester, http.MethodPost, "/v1/tester/invitations", map[string]string{"invitation_code": code}).Code
	}
	for _, test := range []struct {
		name       string
		life       time.Duration
		live, dead func() int
		want       int
		ended      int
	}{
		{name: "session", life: sessionTTL, want: http.StatusOK, ended: http.StatusUnauthorized,
			live: func() int { return f.org(x.org, http.MethodGet, "/v1/session", nil).Code }},
		{name: "presenter token", life: 24 * time.Hour, want: http.StatusOK, ended: http.StatusNotFound,
			live: func() int {
				return f.call(http.MethodPost, "/v1/verify", map[string]string{"grant_id": x.grant.GrantID,
					"presenter_token": presenter.Token, "target": "portal.one.example.test"}, nil, nil).Code
			}},
		{name: "invitation", life: invitationTTL, want: http.StatusOK, ended: http.StatusNotFound,
			live: func() int { return redeem(early) }, dead: func() int { return redeem(late) }},
		{name: "tester token", life: testerTokenTTL, want: http.StatusOK, ended: http.StatusUnauthorized,
			live: func() int { return f.tester(x.tester, http.MethodGet, "/v1/tester/tokens", nil).Code }},
	} {
		if test.dead == nil {
			test.dead = test.live
		}
		f.setClock(start.Add(test.life - time.Second))
		if got := test.live(); got != test.want {
			t.Errorf("%s: HTTP %d before its end", test.name, got)
		}
		f.setClock(start.Add(test.life))
		if got := test.dead(); got != test.ended {
			t.Errorf("%s: HTTP %d at its end", test.name, got)
		}
	}
}

// The key is what a tester keeps when every token has ended or was stolen.
func TestProofOfTheKeyGivesTheAccountBack(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	uri := "/v1/grants/" + x.grant.GrantID + "/bundle"
	private := generateSigner(t)
	first := f.signUpWith("first name", private)
	f.exec(`UPDATE server_drafts SET tester=?`, first.TesterID)
	expect(t, f.tester(first, http.MethodGet, uri, nil), http.StatusOK)

	again := f.signUpWith("second name", private)
	if again.TesterID != first.TesterID ||
		f.count(`SELECT count(*) FROM server_testers WHERE id=? AND name='second name'`, first.TesterID) != 1 {
		t.Fatal("the same key gave another account")
	}
	expect(t, f.tester(first, http.MethodGet, uri, nil), http.StatusUnauthorized)
	expect(t, f.tester(again, http.MethodGet, uri, nil), http.StatusOK)
	stranger := f.signUpWith("stranger", generateSigner(t))
	expect(t, f.tester(stranger, http.MethodGet, uri, nil), http.StatusNotFound)

	// An account from before sign-up asked for the proof stays as it is. Who
	// proves its key gets a new one that reads the same grants.
	f.exec(`UPDATE server_testers SET fingerprint=NULL WHERE id=?`, first.TesterID)
	proved := f.signUpWith("proved", private)
	if proved.TesterID == first.TesterID {
		t.Fatal("an account without proof was taken over")
	}
	expect(t, f.tester(proved, http.MethodGet, uri, nil), http.StatusOK)
	expect(t, f.tester(stranger, http.MethodGet, uri, nil), http.StatusNotFound)

	// It does not work the other way round.
	f.exec(`UPDATE server_drafts SET tester=?`, proved.TesterID)
	f.exec(`UPDATE server_tokens SET tester=? WHERE id=?`, first.TesterID, proved.ID)
	expect(t, f.tester(proved, http.MethodGet, uri, nil), http.StatusNotFound)
}
