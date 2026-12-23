package sig

import (
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
)

// Purpose says what a signature over a digest means. It is part of the signed
// bytes, so that a signature for one purpose never counts for another.
type Purpose string

const (
	// PurposeLegacy is the bare digest that version 1 grants and the
	// revocations of that time have signed. It is verified, never signed.
	PurposeLegacy     Purpose = ""
	PurposeGrant      Purpose = "scopex grant v2"
	PurposeRevocation Purpose = "scopex grant revocation v2"
)

// GrantPurpose returns the purpose of the signatures on a grant of a version.
func GrantPurpose(version int) Purpose {
	if version == grant.LegacyVersion {
		return PurposeLegacy
	}
	return PurposeGrant
}

// Message returns the bytes that an Ed25519 key signs for a digest.
func (p Purpose) Message(digest canon.Digest) []byte {
	if p == PurposeLegacy {
		return digest[:]
	}
	return separated(string(p), digest[:])
}

// Challenge returns the WebAuthn challenge for a digest.
func (p Purpose) Challenge(digest canon.Digest) canon.Digest {
	if p == PurposeLegacy {
		return digest
	}
	return canon.Sum(p.Message(digest))
}

// SignUpMessage is what a tester signs to show that the key of a new account is
// theirs. The origin is the public origin of the server, taken from the
// server's address as the signer knows it.
func SignUpMessage(origin string, nonce, publicKey []byte) []byte {
	return proofMessage("scopex tester sign-up v1", struct {
		Nonce     []byte `json:"nonce"`
		Origin    string `json:"origin"`
		PublicKey []byte `json:"public_key"`
	}{nonce, origin, publicKey})
}

// EnrolmentMessage is what the holder of a raw signing key signs when the key is
// enrolled for an organisation. The origin is as in SignUpMessage.
func EnrolmentMessage(origin, orgID string, challenge, publicKey []byte) []byte {
	return proofMessage("scopex key enrolment v1", struct {
		Challenge []byte `json:"challenge"`
		OrgID     string `json:"org_id"`
		Origin    string `json:"origin"`
		PublicKey []byte `json:"public_key"`
	}{challenge, orgID, origin, publicKey})
}

// proofMessage returns nil if a text is not valid UTF-8. VerifyEd25519 refuses
// an empty message, so such a proof never verifies.
func proofMessage(prefix string, value any) []byte {
	data, err := canon.Marshal(value)
	if err != nil {
		return nil
	}
	return separated(prefix, data)
}

func separated(prefix string, data []byte) []byte {
	return append([]byte(prefix+"\x00"), data...)
}

// UserVerified reports whether the signer was verified by the authenticator, for
// example by PIN or fingerprint. The question does not arise for a raw key. It
// only reads the envelope: check the signature first.
func UserVerified(envelope Envelope) bool {
	switch envelope.Alg {
	case Ed25519:
		return true
	case WebAuthn:
		return len(envelope.AuthenticatorData) > 32 && envelope.AuthenticatorData[32]&flagUserVerified != 0
	default:
		return false
	}
}
