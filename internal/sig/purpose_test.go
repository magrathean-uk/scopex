package sig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"os"
	"testing"

	"filippo.io/edwards25519"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
)

// A server that chooses the digest must not be able to turn a revocation into a
// signature over a grant that it wrote itself, nor the other way round.
func TestPurposesDoNotMix(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	digest := canon.Sum([]byte("grant"))
	if _, err := Sign("signer", private, PurposeLegacy, digest); err == nil {
		t.Error("signed a bare digest")
	}
	if _, err := Sign("signer", private, "something else", digest); err == nil {
		t.Error("signed for an unknown purpose")
	}
	bare := Envelope{KeyID: "signer", Alg: Ed25519, Signature: ed25519.Sign(private, digest[:])}
	signed := map[Purpose]Envelope{PurposeLegacy: bare}
	for _, purpose := range []Purpose{PurposeGrant, PurposeRevocation} {
		envelope, err := Sign("signer", private, purpose, digest)
		if err != nil {
			t.Fatal(err)
		}
		if !UserVerified(envelope) {
			t.Error("a raw key signature counts as made without its user")
		}
		signed[purpose] = envelope
	}
	for made, envelope := range signed {
		for purpose := range signed {
			err := Verify(envelope, public, purpose, digest, WebAuthnPolicy{})
			if (err == nil) != (made == purpose) {
				t.Errorf("signature for %q checked for %q: %v", made, purpose, err)
			}
		}
		err := VerifyRevocation(envelope, public, digest, WebAuthnPolicy{})
		if (err == nil) != (made != PurposeGrant) {
			t.Errorf("signature for %q checked as a revocation: %v", made, err)
		}
	}
}

// Grants handed out before version 2 have to verify for ever. The file, key and
// signature are a frozen example and never change.
func TestVersionOneGrantStillVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/grant-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	g, err := grant.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(digest[:]); got != "AhBF/URWzpy+donnk0re5bco84sTCMU31GA+TIeDCgg=" {
		t.Fatalf("digest changed to %s", got)
	}
	decode := func(text string) []byte {
		data, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	public := decode("gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=")
	envelope := Envelope{KeyID: "signer-1", Alg: Ed25519,
		Signature: decode("ErVEX/KJtr87hpd/04zoVJ8Cyr1UyT8l6UjV+NdIB3PeQQUT4AqfyXpQ64/UwSaEyMUUknQBnsovohOdRvyVDQ==")}
	if err := Verify(envelope, public, GrantPurpose(g.V), digest, WebAuthnPolicy{}); err != nil {
		t.Fatal(err)
	}
	if Verify(envelope, public, GrantPurpose(grant.Version), digest, WebAuthnPolicy{}) == nil {
		t.Error("a bare signature counts for a version 2 grant")
	}
	if g.CheckIssuable() == nil {
		t.Error("a version 1 grant can still be issued")
	}
}

func TestProofMessages(t *testing.T) {
	const origin = "https://scopex.example.test"
	for _, tc := range []struct {
		got  []byte
		want string
	}{
		{SignUpMessage(origin, []byte{1}, []byte{2}), "scopex tester sign-up v1\x00" +
			`{"nonce":"AQ==","origin":"https://scopex.example.test","public_key":"Ag=="}`},
		{EnrolmentMessage(origin, "org-1", []byte{1}, []byte{2}), "scopex key enrolment v1\x00" +
			`{"challenge":"AQ==","org_id":"org-1","origin":"https://scopex.example.test","public_key":"Ag=="}`},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("message = %q, want %q", tc.got, tc.want)
		}
	}
	// A message that cannot be built is empty, and nothing verifies over it.
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	broken := SignUpMessage("\xff", []byte{1}, []byte{2})
	if VerifyEd25519(private.Public().(ed25519.PublicKey), broken, ed25519.Sign(private, broken)) {
		t.Error("accepted a proof over a message that could not be built")
	}
}

func TestWeakEd25519PublicKeys(t *testing.T) {
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if !ValidEd25519PublicKey(public) {
		t.Fatal("refused a genuine key")
	}
	decode := func(text string) []byte {
		data, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	identity := edwards25519.NewIdentityPoint().Bytes()
	orderTwo := decode("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	genuine, err := new(edwards25519.Point).SetBytes(public)
	if err != nil {
		t.Fatal(err)
	}
	small, err := new(edwards25519.Point).SetBytes(orderTwo)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string][]byte{
		"identity":               identity,
		"order two":              orderTwo,
		"order four":             make([]byte, 32),
		"order eight":            decode("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
		"mixed order":            new(edwards25519.Point).Add(genuine, small).Bytes(),
		"non-canonical identity": decode("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"non-canonical sign":     decode("0100000000000000000000000000000000000000000000000000000000000080"),
		"short":                  public[:31],
	} {
		if ValidEd25519PublicKey(key) {
			t.Errorf("accepted a weak key: %s", name)
		}
	}

	// For the identity as a key, R = sB and S = s verify over every message.
	s, err := new(edwards25519.Scalar).SetUniformBytes(bytes.Repeat([]byte{3}, 64))
	if err != nil {
		t.Fatal(err)
	}
	forged := append(new(edwards25519.Point).ScalarBaseMult(s).Bytes(), s.Bytes()...)
	message := []byte("any message")
	if !ed25519.Verify(identity, message, forged) {
		t.Fatal("the forgery does not work, so this test proves nothing")
	}
	if VerifyEd25519(identity, message, forged) {
		t.Error("accepted a signature that anyone can make")
	}
}
