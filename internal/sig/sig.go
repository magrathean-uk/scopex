// Package sig implements detached signatures over Scopex digests.
package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"

	"filippo.io/edwards25519"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
)

type Algorithm string

const (
	Ed25519  Algorithm = "ed25519"
	WebAuthn Algorithm = "webauthn"
)

const MaxSignatures = 16

// Envelope holds a detached signature. WebAuthn fields carry the original bytes.
type Envelope struct {
	KeyID             string    `json:"key_id"`
	Alg               Algorithm `json:"alg"`
	Signature         []byte    `json:"sig"`
	AuthenticatorData []byte    `json:"authenticator_data,omitempty"`
	ClientDataJSON    []byte    `json:"client_data_json,omitempty"`
}

// WebAuthnPolicy supplies trusted relying-party settings independently of the bundle.
type WebAuthnPolicy struct {
	RPID                    string
	Origins                 []string
	RequireUserVerification bool
}

// Sign signs a digest for one purpose with a user-held Ed25519 private key. It
// never signs a bare digest, because the signer could not tell what it is for.
func Sign(keyID string, private ed25519.PrivateKey, purpose Purpose, digest canon.Digest) (Envelope, error) {
	if purpose != PurposeGrant && purpose != PurposeRevocation {
		return Envelope{}, errors.New("a new signature needs the purpose of a grant or a revocation")
	}
	if !grant.ValidID(keyID) || len(private) != ed25519.PrivateKeySize ||
		!bytes.Equal(private, ed25519.NewKeyFromSeed(private.Seed())) {
		return Envelope{}, errors.New("invalid Ed25519 signing key")
	}
	return Envelope{KeyID: keyID, Alg: Ed25519, Signature: ed25519.Sign(private, purpose.Message(digest))}, nil
}

// Validate checks the envelope's version 1 schema before cryptographic verification.
func (e Envelope) Validate() error {
	if !grant.ValidID(e.KeyID) {
		return errors.New("invalid signature key identifier")
	}
	switch e.Alg {
	case Ed25519:
		if len(e.Signature) == ed25519.SignatureSize && len(e.AuthenticatorData) == 0 && len(e.ClientDataJSON) == 0 {
			return nil
		}
	case WebAuthn:
		if len(e.Signature) >= 8 && len(e.Signature) <= 72 &&
			len(e.AuthenticatorData) >= 37 && len(e.AuthenticatorData) <= 4096 &&
			len(e.ClientDataJSON) != 0 && len(e.ClientDataJSON) <= 4096 {
			return nil
		}
	}
	return errors.New("invalid signature envelope")
}

// ValidateSet checks a bounded collection of distinct signers.
func ValidateSet(envelopes []Envelope) error {
	if len(envelopes) == 0 || len(envelopes) > MaxSignatures {
		return errors.New("invalid signature count")
	}
	seen := make(map[string]bool, len(envelopes))
	for _, envelope := range envelopes {
		if err := envelope.Validate(); err != nil {
			return err
		}
		if seen[envelope.KeyID] {
			return errors.New("duplicate signer")
		}
		seen[envelope.KeyID] = true
	}
	return nil
}

// ValidatePublicKey checks a raw Ed25519 key or a deterministic COSE_Key.
func ValidatePublicKey(alg Algorithm, key []byte) error {
	switch alg {
	case Ed25519:
		if ValidEd25519PublicKey(key) {
			return nil
		}
	case WebAuthn:
		_, err := decodeCOSE(key)
		return err
	}
	return errors.New("invalid signing public key")
}

// Verify checks an envelope against a public key, purpose and digest. Callers
// bind the envelope's key ID and algorithm to the trusted key record before
// calling it, and take the purpose from what they check, never from the signer.
func Verify(envelope Envelope, publicKey []byte, purpose Purpose, digest canon.Digest, policy WebAuthnPolicy) error {
	if err := envelope.Validate(); err != nil {
		return err
	}
	if envelope.Alg == WebAuthn {
		return verifyWebAuthn(envelope, publicKey, purpose.Challenge(digest), policy)
	}
	if !VerifyEd25519(publicKey, purpose.Message(digest), envelope.Signature) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

// VerifyRevocation checks a revocation, whose digest is tlog.RevocationDigest.
// It also accepts the bare digest, which revocations logged earlier have signed.
func VerifyRevocation(envelope Envelope, publicKey []byte, digest canon.Digest, policy WebAuthnPolicy) error {
	err := Verify(envelope, publicKey, PurposeRevocation, digest, policy)
	if err != nil && Verify(envelope, publicKey, PurposeLegacy, digest, policy) == nil {
		return nil
	}
	return err
}

// The prime subgroup order minus one, encoded as a little-endian scalar.
var orderMinusOne = func() *edwards25519.Scalar {
	s, err := new(edwards25519.Scalar).SetCanonicalBytes([]byte{
		0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
		0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
	})
	if err != nil {
		panic(err)
	}
	return s
}()

// ValidEd25519PublicKey requires a canonical, non-identity point in the prime subgroup.
func ValidEd25519PublicKey(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(p.Bytes(), key) {
		return false
	}
	identity := edwards25519.NewIdentityPoint()
	if p.Equal(identity) == 1 {
		return false
	}
	q := new(edwards25519.Point).ScalarMult(orderMinusOne, p)
	return q.Add(q, p).Equal(identity) == 1
}

// VerifyEd25519 checks a signature and enforces strict public key validation.
// An empty message is never accepted, because it says nothing.
func VerifyEd25519(public, message, signature []byte) bool {
	return len(message) != 0 && len(signature) == ed25519.SignatureSize &&
		ValidEd25519PublicKey(public) && ed25519.Verify(public, message, signature)
}

// KeyFingerprint identifies the underlying public key across signature envelopes.
func KeyFingerprint(alg Algorithm, key []byte) (canon.Digest, error) {
	switch alg {
	case Ed25519:
		if ValidEd25519PublicKey(key) {
			return canon.Sum(key), nil
		}
	case WebAuthn:
		decoded, err := decodeCOSE(key)
		if err != nil {
			return canon.Digest{}, err
		}
		switch pub := decoded.(type) {
		case ed25519.PublicKey:
			return canon.Sum(pub), nil
		case *ecdsa.PublicKey:
			raw, err := pub.Bytes()
			if err == nil {
				return canon.Sum(raw), nil
			}
		}
	}
	return canon.Digest{}, errors.New("invalid signing public key")
}
