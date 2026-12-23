package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
)

func TestEd25519(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := canon.Sum([]byte("grant"))
	other := canon.Sum([]byte("other"))
	envelope, err := Sign("signer", private, PurposeGrant, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(envelope, public, PurposeGrant, digest, WebAuthnPolicy{}); err != nil {
		t.Fatal(err)
	}
	wrong, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key    []byte
		digest canon.Digest
	}{
		{wrong, digest}, {public, other}, {public[:31], digest},
		{[]byte{1}, digest}, {append([]byte{1}, make([]byte, 31)...), digest},
	} {
		if Verify(envelope, tc.key, PurposeGrant, tc.digest, WebAuthnPolicy{}) == nil {
			t.Error("accepted incorrect digest or public key")
		}
	}
	malleable := envelope
	malleable.Signature = bytes.Clone(envelope.Signature)
	malleable.Signature[63] |= 0x80
	if Verify(malleable, public, PurposeGrant, digest, WebAuthnPolicy{}) == nil {
		t.Fatal("accepted non-canonical Ed25519 scalar")
	}
}

// softwareAuthenticator builds real assertion signatures over browser-style
// client data and authenticator data with independently settable flags.
type softwareAuthenticator struct {
	public []byte
	sign   func([]byte) []byte
}

func newSoftwareAuthenticator(t *testing.T, es256 bool) softwareAuthenticator {
	t.Helper()
	if es256 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := coseCBOR.Marshal(map[int64]any{
			1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:],
		})
		if err != nil {
			t.Fatal(err)
		}
		return softwareAuthenticator{encoded, func(message []byte) []byte {
			digest := canon.Sum(message)
			der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			low, err := CanonicalES256Signature(der)
			if err != nil {
				t.Fatal(err)
			}
			return low
		}}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := coseCBOR.Marshal(map[int64]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return softwareAuthenticator{encoded, func(message []byte) []byte {
		return ed25519.Sign(key, message)
	}}
}

func (a softwareAuthenticator) assertion(rp, origin string, challenge canon.Digest, flags byte, extra string) Envelope {
	data := make([]byte, 37)
	rpHash := canon.Sum([]byte(rp))
	copy(data, rpHash[:])
	data[32] = flags
	data[36] = 1
	client := []byte(`{"type":"webauthn.get", "origin":"` + origin +
		`", "challenge":"` + base64.RawURLEncoding.EncodeToString(challenge[:]) + `"` + extra + `}`)
	return a.signed(data, client)
}

// signed makes an envelope with a genuine signature over any data.
func (a softwareAuthenticator) signed(data, client []byte) Envelope {
	clientHash := canon.Sum(client)
	signature := a.sign(append(bytes.Clone(data), clientHash[:]...))
	return Envelope{KeyID: "key-1", Alg: WebAuthn, Signature: signature, AuthenticatorData: data, ClientDataJSON: client}
}

func TestWebAuthn(t *testing.T) {
	const rp = "example.com"
	const origin = "https://app.example.com"
	for _, algo := range []string{"ES256", "EdDSA"} {
		t.Run(algo, func(t *testing.T) {
			policy := WebAuthnPolicy{RPID: rp, Origins: []string{origin}}
			a := newSoftwareAuthenticator(t, algo == "ES256")
			digest := canon.Sum([]byte("grant"))
			challenge := PurposeGrant.Challenge(digest)
			e := a.assertion(rp, origin, challenge, 0x05, `, "crossOrigin":false,"extraBrowserField":1`)
			if err := Verify(e, a.public, PurposeGrant, digest, policy); err != nil {
				t.Fatal(err)
			}
			extensions, err := coseCBOR.Marshal(map[string]any{"credProtect": 2})
			if err != nil {
				t.Fatal(err)
			}
			withExtensions := a.assertion(rp, origin, challenge, 0x85, "")
			for name, good := range map[string]Envelope{
				"passkey that can be synced": a.assertion(rp, origin, challenge, 0x0d, ""),
				"synced passkey":             a.assertion(rp, origin, challenge, 0x1d, ""),
				"extension data":             a.signed(append(withExtensions.AuthenticatorData, extensions...), withExtensions.ClientDataJSON),
			} {
				if err := Verify(good, a.public, PurposeGrant, digest, policy); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
			for _, bad := range []Envelope{
				a.signed(e.AuthenticatorData, bytes.Replace(e.ClientDataJSON, []byte("webauthn.get"), []byte("webauthn.create"), 1)),
				a.assertion(rp, origin, challenge, 1, `,"topOrigin":"`+origin+`"`),
				a.signed(append(bytes.Clone(e.AuthenticatorData), extensions...), e.ClientDataJSON),
				a.assertion("another.example", origin, challenge, 1, ""),
				a.assertion(rp, "https://elsewhere.example", challenge, 1, ""),
				a.assertion(rp, origin, PurposeGrant.Challenge(canon.Sum([]byte("other"))), 1, ""),
				a.assertion(rp, origin, digest, 1, ""),
				a.assertion(rp, origin, challenge, 0, ""),
				a.assertion(rp, origin, challenge, 0x11, ""),
				a.assertion(rp, origin, challenge, 0x81, ""),
				a.assertion(rp, origin, challenge, 1, `,"crossOrigin":true`),
				a.assertion(rp, origin, challenge, 1, `,"origin":"https://elsewhere.example"`),
			} {
				if Verify(bad, a.public, PurposeGrant, digest, policy) == nil {
					t.Error("accepted wrong WebAuthn assertion")
				}
			}
			for _, purpose := range []Purpose{PurposeLegacy, PurposeRevocation} {
				if Verify(e, a.public, purpose, digest, policy) == nil {
					t.Errorf("accepted a grant assertion for purpose %q", purpose)
				}
				revocation := a.assertion(rp, origin, purpose.Challenge(digest), 5, "")
				if err := VerifyRevocation(revocation, a.public, digest, policy); err != nil {
					t.Errorf("refused a revocation for purpose %q: %v", purpose, err)
				}
			}
			if VerifyRevocation(e, a.public, digest, policy) == nil {
				t.Error("accepted a grant assertion as a revocation")
			}
			if !UserVerified(e) || UserVerified(a.assertion(rp, origin, challenge, 1, "")) {
				t.Error("UserVerified does not follow the flag")
			}
			policy.RequireUserVerification = true
			if Verify(a.assertion(rp, origin, challenge, 1, ""), a.public, PurposeGrant, digest, policy) == nil {
				t.Error("accepted missing user verification")
			}
			nonminimal := append([]byte{a.public[0], 0x18}, a.public[1:]...)
			if Verify(e, nonminimal, PurposeGrant, digest, policy) == nil {
				t.Error("accepted non-canonical COSE map key")
			}
			other := newSoftwareAuthenticator(t, algo == "ES256")
			if Verify(e, other.public, PurposeGrant, digest, policy) == nil {
				t.Error("accepted wrong public key")
			}
			if algo == "ES256" {
				var pair struct{ R, S *big.Int }
				if _, err := asn1.Unmarshal(e.Signature, &pair); err != nil {
					t.Fatal(err)
				}
				pair.S.Sub(elliptic.P256().Params().N, pair.S)
				e.Signature, _ = asn1.Marshal(pair)
				if Verify(e, a.public, PurposeGrant, digest, policy) == nil {
					t.Fatal("accepted high-S WebAuthn signature")
				}
			}
		})
	}
}
