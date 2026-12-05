// Package webauthnreg handles WebAuthn registration with anonymous attestation.
package webauthnreg

import (
	"bytes"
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

// Register checks browser and authenticator binding and returns a validated COSE key.
func Register(input Response, challenge [32]byte, policy sig.WebAuthnPolicy) ([]byte, error) {
	if challenge == ([32]byte{}) || policy.RPID == "" || len(input.ID) == 0 || len(input.ID) > 1023 ||
		len(input.Attestation) == 0 || len(input.Attestation) > 8192 || len(input.ClientData) > 4096 {
		return nil, ErrRegistration
	}
	var client map[string]jsontext.Value
	var typ, origin, encoded string
	if canon.Decode(input.ClientData, &client) != nil ||
		canon.Decode(client["type"], &typ) != nil || typ != "webauthn.create" ||
		canon.Decode(client["origin"], &origin) != nil || !slices.Contains(policy.Origins, origin) ||
		canon.Decode(client["challenge"], &encoded) != nil ||
		encoded != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		return nil, ErrRegistration
	}
	if cross, exists := client["crossOrigin"]; exists && !bytes.Equal(cross, []byte("false")) {
		return nil, ErrRegistration
	}
	if _, exists := client["topOrigin"]; exists {
		return nil, ErrRegistration
	}
	var attestation struct {
		Format    string         `cbor:"fmt,required"`
		AuthData  []byte         `cbor:"authData,required"`
		Statement map[string]any `cbor:"attStmt,required"`
	}
	if err := decode.Unmarshal(input.Attestation, &attestation); err != nil ||
		attestation.Format != "none" || attestation.Statement == nil || len(attestation.Statement) != 0 {
		return nil, ErrRegistration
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
		return nil, ErrRegistration
	}
	flags := auth[32]
	if flags&(up|uv|at) != up|uv|at || flags & ^byte(up|uv|be|bs|at|ed) != 0 ||
		(flags&bs != 0 && flags&be == 0) {
		return nil, ErrRegistration
	}
	idLen := int(auth[53])<<8 | int(auth[54])
	if idLen != len(input.ID) || len(auth) <= 55+idLen || !bytes.Equal(auth[55:55+idLen], input.ID) {
		return nil, ErrRegistration
	}
	var cose map[int64]any
	rest, err := decode.UnmarshalFirst(auth[55+idLen:], &cose)
	if err != nil {
		return nil, ErrRegistration
	}
	if flags&ed != 0 {
		var extensions map[string]any
		if decode.Unmarshal(rest, &extensions) != nil || extensions == nil {
			return nil, ErrRegistration
		}
	} else if len(rest) != 0 {
		return nil, ErrRegistration
	}
	key, err := encode.Marshal(cose)
	if err != nil || sig.ValidatePublicKey(sig.WebAuthn, key) != nil {
		return nil, ErrRegistration
	}
	return key, nil
}
