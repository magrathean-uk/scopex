// Package webauthnreg handles WebAuthn registration. It learns nothing about the
// authenticator: attestation is either absent or made by the credential itself.
package webauthnreg

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"slices"

	"github.com/fxamacker/cbor/v2"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
)

var ErrRegistration = errors.New("invalid WebAuthn registration")

var decode = func() cbor.DecMode {
	mode, err := (cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden, MaxNestedLevels: 8, MaxArrayElements: 32, MaxMapPairs: 32,
		IntDec: cbor.IntDecConvertSignedOrFail, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

var encode = func() cbor.EncMode {
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

type Response struct {
	ID          []byte `json:"credential_id"`
	Attestation []byte `json:"attestation_object"`
	ClientData  []byte `json:"client_data_json"`
}

// Credential is a new passkey. The backup flags are the authenticator's own
// statement: nothing proves them.
type Credential struct {
	PublicKey      []byte // canonical COSE key
	BackupEligible bool   // the private key can be synced to other devices
	BackedUp       bool   // the private key was backed up at registration
}

// Register checks browser and authenticator binding and returns the credential
// with a validated COSE key. An Ed25519 key needs a self attestation.
func Register(input Response, challenge [32]byte, policy sig.WebAuthnPolicy) (Credential, error) {
	if challenge == ([32]byte{}) || policy.RPID == "" || len(input.ID) == 0 || len(input.ID) > 1023 ||
		len(input.Attestation) == 0 || len(input.Attestation) > 8192 || len(input.ClientData) > 4096 {
		return Credential{}, ErrRegistration
	}
	var client map[string]jsontext.Value
	var typ, origin, encoded string
	if canon.Decode(input.ClientData, &client) != nil ||
		canon.Decode(client["type"], &typ) != nil || typ != "webauthn.create" ||
		canon.Decode(client["origin"], &origin) != nil || !slices.Contains(policy.Origins, origin) ||
		canon.Decode(client["challenge"], &encoded) != nil ||
		encoded != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		return Credential{}, ErrRegistration
	}
	if cross, exists := client["crossOrigin"]; exists && !bytes.Equal(cross, []byte("false")) {
		return Credential{}, ErrRegistration
	}
	if _, exists := client["topOrigin"]; exists {
		return Credential{}, ErrRegistration
	}
	var attestation struct {
		Format    string         `cbor:"fmt,required"`
		AuthData  []byte         `cbor:"authData,required"`
		Statement map[string]any `cbor:"attStmt,required"`
	}
	if err := decode.Unmarshal(input.Attestation, &attestation); err != nil || attestation.Statement == nil {
		return Credential{}, ErrRegistration
	}
	auth := attestation.AuthData
	const (
		up = 0x01 // User present.
		uv = 0x04 // User verified.
		be = 0x08 // Backup eligible.
		bs = 0x10 // Backed up.
		at = 0x40 // Attested credential data is present.
		ed = 0x80 // Authenticator extension data is present.
	)
	rpHash := sha256.Sum256([]byte(policy.RPID))
	if len(auth) < 55 || !bytes.Equal(auth[:32], rpHash[:]) {
		return Credential{}, ErrRegistration
	}
	flags := auth[32]
	if flags&(up|uv|at) != up|uv|at || flags & ^byte(up|uv|be|bs|at|ed) != 0 ||
		(flags&bs != 0 && flags&be == 0) {
		return Credential{}, ErrRegistration
	}
	idLen := int(auth[53])<<8 | int(auth[54])
	if idLen != len(input.ID) || len(auth) <= 55+idLen || !bytes.Equal(auth[55:55+idLen], input.ID) {
		return Credential{}, ErrRegistration
	}
	var cose map[int64]any
	rest, err := decode.UnmarshalFirst(auth[55+idLen:], &cose)
	if err != nil {
		return Credential{}, ErrRegistration
	}
	if flags&ed != 0 {
		var extensions map[string]any
		if decode.Unmarshal(rest, &extensions) != nil || extensions == nil {
			return Credential{}, ErrRegistration
		}
	} else if len(rest) != 0 {
		return Credential{}, ErrRegistration
	}
	key, err := encode.Marshal(cose)
	if err != nil || sig.ValidatePublicKey(sig.WebAuthn, key) != nil {
		return Credential{}, ErrRegistration
	}
	switch attestation.Format {
	case "none":
		// Nothing here proves the key. An Ed25519 key has the same identity as a
		// raw key, whose holder would be kept out if somebody else enrolled it.
		if len(attestation.Statement) != 0 || cose[3] == int64(-8) {
			return Credential{}, ErrRegistration
		}
	case "packed":
		// Although the page asks for no attestation, a browser may pass on a self
		// attestation, which names no authenticator model (all-zero AAGUID).
		if !bytes.Equal(auth[37:53], make([]byte, 16)) ||
			!selfAttested(attestation.Statement, cose, auth, input.ClientData) {
			return Credential{}, ErrRegistration
		}
	default:
		return Credential{}, ErrRegistration
	}
	return Credential{PublicKey: key, BackupEligible: flags&be != 0, BackedUp: flags&bs != 0}, nil
}

// selfAttested checks a packed statement that the credential key itself signed.
// The caller has validated the key.
func selfAttested(statement map[string]any, cose map[int64]any, auth, clientData []byte) bool {
	signature, _ := statement["sig"].([]byte)
	// Exactly alg and sig: a certificate chain (x5c) would need trust in its issuer.
	if len(statement) != 2 || len(signature) == 0 || statement["alg"] != cose[3] {
		return false
	}
	clientHash := sha256.Sum256(clientData)
	signed := slices.Concat(auth, clientHash[:])
	x, _ := cose[-2].([]byte)
	if cose[3] == int64(-8) {
		return ed25519.Verify(x, signed, signature)
	}
	y, _ := cose[-3].([]byte)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	digest := sha256.Sum256(signed)
	return err == nil && ecdsa.VerifyASN1(key, digest[:], signature)
}
