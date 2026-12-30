package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/webauthnreg"
)

type registrationOption struct {
	CeremonyID string       `json:"ceremony_id"`
	Challenge  canon.Digest `json:"challenge"`
	RPID       string       `json:"rp_id"`
	UserHandle []byte       `json:"user_handle"`
	UserName   string       `json:"user_name"`
	Timeout    int64        `json:"timeout_ms"`
	Exclude    [][]byte     `json:"exclude_credentials"`
}

type registrationResponse struct {
	Ceremony string `json:"ceremony_id"`
	webauthnreg.Response
}

func registration(t *testing.T, opt registrationOption, key *ecdsa.PrivateKey, id []byte, flags byte, origin, rp string) registrationResponse {
	t.Helper()
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := mode.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 55)
	hash := sha256.Sum256([]byte(rp))
	copy(data, hash[:])
	data[32] = flags
	data[53] = byte(len(id) >> 8)
	data[54] = byte(len(id))
	data = append(data, id...)
	data = append(data, cose...)
	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	if err != nil {
		t.Fatal(err)
	}
	client, err := canon.Marshal(map[string]any{
		"type": "webauthn.create", "origin": origin, "crossOrigin": false,
		"challenge": base64.RawURLEncoding.EncodeToString(opt.Challenge[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	return registrationResponse{opt.CeremonyID, webauthnreg.Response{ID: id, Attestation: attestation, ClientData: client}}
}

func passkeyAssertion(t *testing.T, opt signOptionsResponse, key *ecdsa.PrivateKey, id string, flags byte, extra bool) signingRequest {
	t.Helper()
	fields := map[string]any{
		"type": "webauthn.get", "origin": fakeOrigin, "crossOrigin": false,
		"challenge": base64.RawURLEncoding.EncodeToString(opt.Challenge[:]),
	}
	if extra {
		fields["private_notes"] = "a validly signed field that cannot enter the public log"
	}
	client, err := canon.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	authData := make([]byte, 37)
	hash := sha256.Sum256([]byte(opt.RPID))
	copy(authData, hash[:])
	authData[32] = flags
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(authData, clientHash[:]...))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &decoded); err != nil {
		t.Fatal(err)
	}
	// Force the non-canonical ES256 signature browsers are allowed to return.
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(new(big.Int).Set(n), 1)
	if decoded.S.Cmp(half) <= 0 {
		decoded.S.Sub(n, decoded.S)
	}
	der, err = asn1.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return signingRequest{Signature: sig.Envelope{
		KeyID: id, Alg: sig.WebAuthn, Signature: der, AuthenticatorData: authData, ClientDataJSON: client,
	}, Ceremony: opt.CeremonyID, CredentialID: opt.Credential}
}

func TestPasskeyRegistrationSigningAndRevocation(t *testing.T) {
	f := newServer(t, nil, Options{})
	signer := f.login("alice")
	secondSession := f.login("alice")
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	regPath := "/v1/org/keys/webauthn"
	optionsForRegistration := func() registrationOption {
		return decodeValue[registrationOption](t,
			expect(t, f.org(signer, http.MethodPost, regPath+"/options", nil), http.StatusOK))
	}
	id := []byte("synthetic credential")
	for _, bad := range []struct {
		flags      byte
		origin, rp string
	}{
		{0x41, fakeOrigin, "localhost"}, {0x45, "https://other.test", "localhost"}, {0x45, fakeOrigin, "other.test"},
	} {
		opt := optionsForRegistration()
		// The ceremony is used up, whatever was wrong with the answer.
		badResponse := registration(t, opt, private, id, bad.flags, bad.origin, bad.rp)
		expect(t, f.org(signer, http.MethodPost, regPath, badResponse), http.StatusBadRequest)
		goodResponse := registration(t, opt, private, id, 0x45, fakeOrigin, "localhost")
		expectCode(t, f.org(signer, http.MethodPost, regPath, goodResponse), http.StatusConflict, "ceremony_expired")
	}
	otherChallenge := optionsForRegistration()
	otherChallenge.Challenge = canon.Sum([]byte("another challenge"))
	expect(t, f.org(signer, http.MethodPost, regPath,
		registration(t, otherChallenge, private, id, 0x45, fakeOrigin, "localhost")), http.StatusBadRequest)
	r := registration(t, optionsForRegistration(), private, id, 0x45, fakeOrigin, "localhost")
	expectCode(t, f.org(secondSession, http.MethodPost, regPath, r), http.StatusConflict, "ceremony_expired")
	pub := decodeValue[listedKey](t, expect(t, f.org(signer, http.MethodPost, regPath, r), http.StatusCreated))
	if pub.Algorithm != sig.WebAuthn || pub.Assurance != tlog.IDPAdmin {
		t.Fatal("passkey status differs from authenticated administrator")
	}
	expectCode(t, f.org(signer, http.MethodPost, regPath, r), http.StatusConflict, "ceremony_expired")

	tester, _ := f.signup("passkey tester")
	f.invite(signer, tester)
	raw := expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draftData(t, signer.org, "")), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	signPath := "/v1/org/drafts/" + g.GrantID + "/sign"
	optionsFor := func(path string) signOptionsResponse {
		return decodeValue[signOptionsResponse](t, expect(t,
			f.org(signer, http.MethodPost, path+"/options", keySelection{pub.KeyID}), http.StatusOK))
	}
	opt := optionsFor(signPath)
	if opt.Challenge != sig.PurposeGrant.Challenge(canon.Sum(raw)) {
		t.Fatal("challenge does not cover the purpose and the canonical grant")
	}
	noUV := passkeyAssertion(t, opt, private, pub.KeyID, 0x01, false)
	expect(t, f.org(signer, http.MethodPost, signPath, noUV), http.StatusBadRequest)
	expectCode(t, f.org(signer, http.MethodPost, signPath, passkeyAssertion(t, opt, private, pub.KeyID, 0x05, false)),
		http.StatusConflict, "ceremony_expired")
	good := passkeyAssertion(t, optionsFor(signPath), private, pub.KeyID, 0x05, false)
	expectCode(t, f.org(secondSession, http.MethodPost, signPath, good), http.StatusConflict, "ceremony_expired")
	response := expect(t, f.org(signer, http.MethodPost, signPath, good), http.StatusOK)
	b, err := bundle.Decode(response)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(b.Signatures[0], b.Keys[0].Enrolment.Entry.PublicKey, sig.PurposeGrant, canon.Sum(raw), f.app.webPolicy); err != nil {
		t.Fatal("published browser signature must be canonical and verify")
	}
	// A signer who lost the answer sends the approval again and gets the bundle.
	expect(t, f.org(signer, http.MethodPost, signPath, good), http.StatusOK)

	revokePath := "/v1/org/grants/" + g.GrantID + "/revoke"
	revoke := optionsFor(revokePath)
	// The page works out the same value from the grant under review.
	digest, err := tlog.RevocationDigest(signer.org, canon.Sum(raw), revoke.RevokedAt)
	if err != nil || revoke.Challenge != sig.PurposeRevocation.Challenge(digest) {
		t.Fatalf("challenge does not cover the purpose and the revocation: %v", err)
	}
	expect(t, f.org(signer, http.MethodPost, revokePath, passkeyAssertion(t, revoke, private, pub.KeyID, 0x05, true)), http.StatusBadRequest)
	revoke = optionsFor(revokePath)
	expect(t, f.org(signer, http.MethodPost, revokePath, passkeyAssertion(t, revoke, private, pub.KeyID, 0x05, false)), http.StatusOK)
}

// The page must learn that the sign-in is too old before the authenticator
// stores a passkey, and say what to do. A raw key is refused as early.
func TestOldSignInIsRefusedBeforeThePasskeyIsMade(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Now().UTC().Truncate(time.Second)
	f.setClock(start)
	alice := f.signInAs("alice")
	f.setClock(start.Add(recentSignInAge + time.Second))
	policy := map[string]int{"minimum_signers": 2}
	for _, route := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/v1/org/keys/webauthn/options", nil},
		{http.MethodPost, "/v1/org/keys/ed25519/options", nil},
		{http.MethodPut, "/v1/org/policy", policy},
	} {
		expectCode(t, f.org(alice, route.method, route.path, route.body), http.StatusForbidden, "recent_sign_in_required")
	}
	// Reading needs no recent sign-in, and a change still works at the limit.
	expect(t, f.org(alice, http.MethodGet, "/v1/org/policy", nil), http.StatusOK)
	f.setClock(start.Add(recentSignInAge))
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", policy), http.StatusNoContent)
	page := string(expect(t, f.call(http.MethodGet, "/shared.js", nil, nil, nil), http.StatusOK))
	for _, code := range []string{"recent_sign_in_required", "account_blocked"} {
		if !strings.Contains(page, "\n  "+code+": ") {
			t.Errorf("the page has no advice for %s", code)
		}
	}
}
