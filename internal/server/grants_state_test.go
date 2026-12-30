package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// orgDraft makes a draft as a member and returns its ID and canonical bytes.
func (f *httpFixture) orgDraft(c cookieHeader, tester testerHeader) (string, []byte) {
	f.t.Helper()
	raw := expect(f.t, f.org(c, http.MethodPost, "/v1/org/drafts", draftData(f.t, "", tester.TesterID)), http.StatusCreated)
	return decodeValue[grant.Grant](f.t, raw).GrantID, raw
}

func (f *httpFixture) stateFor(c cookieHeader, id string) grantState {
	f.t.Helper()
	return decodeValue[grantState](f.t, expect(f.t, f.org(c, http.MethodGet, "/v1/grants/"+id+"/state", nil), http.StatusOK))
}

// revocation returns the signed request that revokes a grant, and its time.
func (f *httpFixture) revocation(c cookieHeader, private ed25519.PrivateKey, keyID, id string) (signingRequest, time.Time) {
	f.t.Helper()
	options := decodeValue[signOptionsResponse](f.t, expect(f.t,
		f.org(c, http.MethodPost, "/v1/org/grants/"+id+"/revoke/options", keySelection{keyID}), http.StatusOK))
	envelope, err := sig.Sign(keyID, private, sig.PurposeRevocation, options.Challenge)
	if err != nil {
		f.t.Fatal(err)
	}
	return signingRequest{Signature: envelope, Ceremony: options.CeremonyID}, options.RevokedAt
}

// Whoever lost an answer can ask what happened and send the request again.
func TestStateAndRepeatAfterALostAnswer(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir, other := f.login("alice"), f.login("amir"), f.login("other")
	a, b := generateSigner(t), generateSigner(t)
	aKey, bKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, "")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	tester, _ := f.signup("lost answer")
	id, raw := f.orgDraft(alice, tester)
	uri, sign := "/v1/grants/"+id+"/state", "/v1/org/drafts/"+id+"/sign"
	check := func(name string, got grantState, status string, signatures int, byMe bool) {
		t.Helper()
		if got.Status != status || got.Signatures != signatures || got.Required != 2 || got.ByMe == nil || *got.ByMe != byMe ||
			(got.IssuedAt != nil) != (status != "pending") || (got.RevokedAt != nil) != (status == "revoked") {
			t.Fatalf("%s: unexpected state %+v", name, got)
		}
	}
	check("draft", f.stateFor(alice, id), "pending", 0, false)
	for range 2 {
		got := decodeValue[grantState](t, expect(t,
			f.org(alice, http.MethodPost, sign, signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted))
		if got.Status != "pending" || got.Signatures != 1 || got.Required != 2 {
			t.Fatalf("unexpected answer %+v", got)
		}
	}
	check("approver", f.stateFor(alice, id), "pending", 1, true)
	check("colleague", f.stateFor(amir, id), "pending", 1, false)
	if got := decodeValue[grantState](t, expect(t, f.tester(tester, http.MethodGet, uri, nil), http.StatusOK)); got.ByMe != nil || got.Signatures != 1 {
		t.Fatalf("unexpected state for the tester %+v", got)
	}
	expect(t, f.org(other, http.MethodGet, uri, nil), http.StatusNotFound)
	stranger, _ := f.signup("stranger")
	expect(t, f.tester(stranger, http.MethodGet, uri, nil), http.StatusNotFound)

	size := f.head().Size
	issued := expect(t, f.org(amir, http.MethodPost, sign, signedGrant(t, b, bKey.KeyID, raw)), http.StatusOK)
	for _, again := range []*httptest.ResponseRecorder{
		f.org(amir, http.MethodPost, sign, signedGrant(t, b, bKey.KeyID, raw)),
		f.org(alice, http.MethodPost, sign, signedGrant(t, a, aKey.KeyID, raw)),
	} {
		if !bytes.Equal(expect(t, again, http.StatusOK), issued) {
			t.Fatal("a repeated approval gave another bundle")
		}
	}
	member := f.login("member")
	expect(t, f.org(member, http.MethodPost, sign, signedGrant(t, a, aKey.KeyID, raw)), http.StatusNotFound)
	check("issued", f.stateFor(alice, id), "issued", 2, true)
	check("issued, no signer", f.stateFor(member, id), "issued", 2, false)
	if got := f.head().Size; got != size+1 {
		t.Fatalf("%d leaves for one issue", got-size)
	}

	revoke := "/v1/org/grants/" + id + "/revoke"
	request, at := f.revocation(alice, a, aKey.KeyID, id)
	for _, from := range []string{"1", "9999", "-1", "x"} {
		expectCode(t, f.org(alice, http.MethodPost, revoke+"?from="+from, request), http.StatusBadRequest, "invalid_request")
	}
	check("refused revocation", f.stateFor(alice, id), "issued", 2, true)
	b2, err := bundle.Decode(issued)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"revocation", "repeated revocation"} {
		status, err := verify.DecodeRevocationStatus(expect(t, f.org(alice, http.MethodPost, revoke, request), http.StatusOK))
		if err != nil {
			t.Fatal(err)
		}
		if len(status.Revocations) != 1 || status.Revocations[0].Entry.Type != tlog.GrantRevoke ||
			status.Revocations[0].Entry.GrantDigest != b2.Issue.Entry.GrantDigest || !status.Revocations[0].Entry.RevokedAt.Equal(at) {
			t.Fatalf("%s: unexpected leaves %+v", name, status.Revocations)
		}
		lookup := verify.RevocationStatusFunc(func(context.Context, verify.RevocationQuery) (verify.RevocationStatus, error) { return status, nil })
		got := verify.Verify(t.Context(), b2, "portal.one.example.test", time.Now().UTC(), f.offlinePolicy(lookup), nil)
		if got.Status != verify.Revoked || slices.Contains(got.Reasons, verify.RevocationUnverified) {
			t.Fatalf("%s is not proved: %s %v", name, got.Status, got.Reasons)
		}
	}
	if got := f.head().Size; got != size+2 {
		t.Fatalf("%d leaves for one issue and one revocation", got-size)
	}
	check("revoked", f.stateFor(amir, id), "revoked", 2, true)
	expect(t, f.org(alice, http.MethodPost, sign, signedGrant(t, a, aKey.KeyID, raw)), http.StatusConflict)
}

func TestStateAfterTheWindow(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	open, _ := f.orgDraft(x.org, x.tester)
	f.setClock(time.Now().UTC().Add(2 * time.Hour))
	if got := f.stateFor(x.org, x.grant.GrantID); got.Status != "expired" || got.IssuedAt == nil {
		t.Fatalf("unexpected state of the grant %+v", got)
	}
	if got := f.stateFor(x.org, open); got.Status != "expired" || got.IssuedAt != nil {
		t.Fatalf("unexpected state of the draft %+v", got)
	}
}

// A key logged as idp-admin vouches for the role until the grant is issued, not
// only when its owner signs.
func TestStoredApprovalEndsWithItsAuthority(t *testing.T) {
	for name, end := range map[string]func(*httpFixture){
		"role lost": func(f *httpFixture) { f.login("alice-demoted") },
		"blocked": func(f *httpFixture) {
			f.exec(`UPDATE server_members SET blocked=1 WHERE principal IN (SELECT principal FROM server_approvals)`)
		},
		"key revoked": func(f *httpFixture) {
			alice := f.login("alice")
			for id := range f.listKeys(alice, "") {
				expect(f.t, f.org(alice, http.MethodPost, "/v1/org/keys/"+id+"/revoke", nil), http.StatusOK)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			alice, amir, member := f.login("alice"), f.login("amir"), f.login("member")
			a, b, c := generateSigner(t), generateSigner(t), generateSigner(t)
			aKey, bKey, cKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, ""), f.addSigner(member, c, "")
			expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
			tester, _ := f.signup("authority")
			id, raw := f.orgDraft(alice, tester)
			path := "/v1/org/drafts/" + id + "/sign"
			expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)
			end(f)
			size := f.head().Size
			expect(t, f.org(member, http.MethodPost, path, signedGrant(t, c, cKey.KeyID, raw)), http.StatusAccepted)
			if got := f.stateFor(amir, id); got.Status != "pending" || got.Signatures != 1 || f.head().Size != size {
				t.Fatalf("the old approval still counts: %+v", got)
			}
			expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, b, bKey.KeyID, raw)), http.StatusOK)
		})
	}
}

func (f *httpFixture) addPasskey(c cookieHeader) (*ecdsa.PrivateKey, listedKey) {
	f.t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return private, decodeValue[listedKey](f.t, expect(f.t, f.org(c, http.MethodPost, "/v1/org/keys/webauthn",
		registration(f.t, f.registrationOptions(c), private, []byte("synthetic credential"), 0x45, fakeOrigin, "localhost")), http.StatusCreated))
}

// An approval that a new one could not repeat must not stop the grant for good.
func TestStoredApprovalThatCannotIssue(t *testing.T) {
	for name, spoil := range map[string]func(*httpFixture, signingRequest){
		"another public origin": func(f *httpFixture, _ signingRequest) {
			f.app.webPolicy.Origins = []string{"https://new.example.test"}
		},
		"assertion that cannot be published": func(f *httpFixture, unpublishable signingRequest) {
			raw, err := canon.Marshal(unpublishable.Signature)
			if err != nil {
				f.t.Fatal(err)
			}
			f.exec(`UPDATE server_approvals SET envelope=?`, raw)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			alice, amir, member := f.login("alice"), f.login("amir"), f.login("member")
			private, key := f.addPasskey(alice)
			b, c := generateSigner(t), generateSigner(t)
			bKey, cKey := f.addSigner(amir, b, ""), f.addSigner(member, c, "")
			expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
			tester, _ := f.signup("stored approval")
			id, raw := f.orgDraft(alice, tester)
			path := "/v1/org/drafts/" + id + "/sign"
			opt := decodeValue[signOptionsResponse](t, expect(t, f.org(alice, http.MethodPost, path+"/options", keySelection{key.KeyID}), http.StatusOK))
			expect(t, f.org(alice, http.MethodPost, path, passkeyAssertion(t, opt, private, key.KeyID, 0x05, false)), http.StatusAccepted)
			if got := f.stateFor(alice, id); got.Signatures != 1 {
				t.Fatalf("the approval does not count: %+v", got)
			}
			unpublishable := passkeyAssertion(t, opt, private, key.KeyID, 0x05, true)
			low, err := sig.CanonicalES256Signature(unpublishable.Signature.Signature)
			if err != nil {
				t.Fatal(err)
			}
			unpublishable.Signature.Signature = low
			spoil(f, unpublishable)
			if got := f.stateFor(alice, id); got.Signatures != 0 || *got.ByMe {
				t.Fatalf("the approval still counts: %+v", got)
			}
			expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, b, bKey.KeyID, raw)), http.StatusAccepted)
			expect(t, f.org(member, http.MethodPost, path, signedGrant(t, c, cKey.KeyID, raw)), http.StatusOK)
		})
	}
}

func TestPasskeyThatCannotSignTheDraft(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir := f.login("alice"), f.login("amir")
	f.addSigner(amir, generateSigner(t), "")
	tester, _ := f.signup("passkey limits")
	early, earlyRaw := f.orgDraft(amir, tester)
	raw := generateSigner(t)
	rawKey := f.addSigner(alice, raw, "")
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/drafts/"+early+"/sign", signedGrant(t, raw, rawKey.KeyID, earlyRaw)),
		http.StatusConflict, "key_newer_than_draft")

	private, key := f.addPasskey(alice)
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/drafts/"+early+"/sign/options", keySelection{key.KeyID}),
		http.StatusConflict, "key_newer_than_draft")

	// A key whose assertions cannot enter the public log could never revoke.
	id, _ := f.orgDraft(alice, tester)
	path := "/v1/org/drafts/" + id + "/sign"
	size := f.head().Size
	sign := func(extra bool) *httptest.ResponseRecorder {
		t.Helper()
		opt := decodeValue[signOptionsResponse](t, expect(t, f.org(alice, http.MethodPost, path+"/options", keySelection{key.KeyID}), http.StatusOK))
		return f.org(alice, http.MethodPost, path, passkeyAssertion(t, opt, private, key.KeyID, 0x05, extra))
	}
	expectCode(t, sign(true), http.StatusBadRequest, "assertion_not_publishable")
	if f.head().Size != size {
		t.Fatal("the refused signature issued the grant")
	}
	expect(t, sign(false), http.StatusOK)
}

func TestPublicAssertion(t *testing.T) {
	for _, test := range []struct {
		value any
		want  bool
	}{
		{"org.mozilla.firefox", true},
		{"com.example.Browser_2", true},
		{"browser", false},
		{"org..browser", false},
		{"org.browser\n", false},
		{"org.browser with private notes", false},
		{"org." + strings.Repeat("a", 97), false},
		{5, false},
	} {
		client, err := canon.Marshal(map[string]any{"type": "webauthn.get", "androidPackageName": test.value})
		if err != nil {
			t.Fatal(err)
		}
		if got := publicAssertion(sig.Envelope{AuthenticatorData: make([]byte, 37), ClientDataJSON: client}); got != test.want {
			t.Errorf("androidPackageName %q: %t", test.value, got)
		}
	}
}
