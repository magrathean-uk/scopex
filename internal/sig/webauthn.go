package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"math/big"
	"slices"

	"github.com/fxamacker/cbor/v2"

	"github.com/magrathean-uk/scopex/internal/canon"
)

var strictCBOR = func() cbor.DecMode {
	mode, err := (cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  4,
		MaxArrayElements: 16,
		MaxMapPairs:      16,
		IntDec:           cbor.IntDecConvertSignedOrFail,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

var coseCBOR = func() cbor.EncMode {
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// flagUserVerified is the UV flag of the authenticator data.
const flagUserVerified = 0x04

func decodeCOSE(raw []byte) (any, error) {
	bad := errors.New("invalid WebAuthn COSE public key")
	var m map[int64]any
	if len(raw) == 0 || len(raw) > 256 || strictCBOR.Unmarshal(raw, &m) != nil {
		return nil, bad
	}
	encoded, err := coseCBOR.Marshal(m)
	if err != nil || !bytes.Equal(encoded, raw) {
		return nil, bad
	}
	x, _ := m[-2].([]byte)
	if len(x) != 32 {
		return nil, bad
	}
	switch {
	case len(m) == 4 && m[1] == int64(1) && m[3] == int64(-8) && m[-1] == int64(6):
		if ValidEd25519PublicKey(x) {
			return ed25519.PublicKey(x), nil
		}
	case len(m) == 5 && m[1] == int64(2) && m[3] == int64(-7) && m[-1] == int64(1):
		y, _ := m[-3].([]byte)
		if len(y) == 32 {
			encodedPoint := append([]byte{4}, x...)
			encodedPoint = append(encodedPoint, y...)
			key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), encodedPoint)
			if err == nil {
				return key, nil
			}
		}
	}
	return nil, bad
}

func verifyWebAuthn(e Envelope, rawKey []byte, want canon.Digest, policy WebAuthnPolicy) error {
	key, err := decodeCOSE(rawKey)
	if err != nil {
		return err
	}
	var fields map[string]jsontext.Value
	if err := canon.Decode(e.ClientDataJSON, &fields); err != nil {
		return errors.New("invalid WebAuthn client data")
	}
	var typ, challenge, origin string
	if canon.Decode(fields["type"], &typ) != nil || typ != "webauthn.get" ||
		canon.Decode(fields["challenge"], &challenge) != nil ||
		challenge != base64.RawURLEncoding.EncodeToString(want[:]) ||
		canon.Decode(fields["origin"], &origin) != nil || origin == "" ||
		!slices.Contains(policy.Origins, origin) || policy.RPID == "" {
		return errors.New("WebAuthn client data failed policy")
	}
	if cross, ok := fields["crossOrigin"]; ok && !bytes.Equal(cross, []byte("false")) {
		return errors.New("cross-origin WebAuthn assertion")
	}
	if _, ok := fields["topOrigin"]; ok {
		return errors.New("cross-origin WebAuthn assertion")
	}

	auth := e.AuthenticatorData
	rpHash := canon.Sum([]byte(policy.RPID))
	flags := auth[32]
	const (
		up = 0x01
		uv = flagUserVerified
		be = 0x08
		bs = 0x10
		ed = 0x80
	)
	if !bytes.Equal(auth[:32], rpHash[:]) || flags&up == 0 ||
		(policy.RequireUserVerification && flags&uv == 0) ||
		flags & ^byte(up|uv|be|bs|ed) != 0 || (flags&bs != 0 && flags&be == 0) {
		return errors.New("WebAuthn authenticator data failed policy")
	}
	if flags&ed != 0 {
		var extensions map[string]any
		if strictCBOR.Unmarshal(auth[37:], &extensions) != nil || extensions == nil {
			return errors.New("invalid WebAuthn authenticator extensions")
		}
	} else if len(auth) != 37 {
		return errors.New("unexpected WebAuthn authenticator data")
	}

	clientHash := canon.Sum(e.ClientDataJSON)
	signed := append(bytes.Clone(auth), clientHash[:]...)
	switch key := key.(type) {
	case ed25519.PublicKey:
		if ed25519.Verify(key, signed, e.Signature) {
			return nil
		}
	case *ecdsa.PublicKey:
		normal, err := CanonicalES256Signature(e.Signature)
		d := canon.Sum(signed)
		if err == nil && bytes.Equal(normal, e.Signature) && ecdsa.VerifyASN1(key, d[:], e.Signature) {
			return nil
		}
	}
	return errors.New("invalid WebAuthn signature")
}

// CanonicalES256Signature converts a strict DER P-256 signature to low-S form.
// The browser adapter can apply this once when preparing a new envelope.
func CanonicalES256Signature(der []byte) ([]byte, error) {
	bad := errors.New("invalid ES256 signature encoding")
	var sig struct {
		R, S *big.Int
	}
	if len(der) < 8 || len(der) > 72 {
		return nil, bad
	}
	rest, err := asn1.Unmarshal(der, &sig)
	order := elliptic.P256().Params().N
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil ||
		sig.R.Sign() <= 0 || sig.R.Cmp(order) >= 0 || sig.S.Sign() <= 0 || sig.S.Cmp(order) >= 0 {
		return nil, bad
	}
	canonical, err := asn1.Marshal(sig)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, bad
	}
	half := new(big.Int).Rsh(order, 1)
	if sig.S.Cmp(half) <= 0 {
		return canonical, nil
	}
	sig.S.Sub(order, sig.S)
	return asn1.Marshal(sig)
}
