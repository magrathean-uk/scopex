package webauthnreg

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/magrathean-uk/scopex/internal/sig"
)

const testOrigin = "https://scopex.example.test"

var testPolicy = sig.WebAuthnPolicy{RPID: "scopex.example.test", Origins: []string{testOrigin}, RequireUserVerification: true}

// ceremony is what a browser and an authenticator put into a registration. A
// case starts from the valid one and changes a single field.
type ceremony struct {
	client     map[string]any
	rp         string
	flags      byte
	aaguid     [16]byte
	id, authID []byte // as the browser reports it, and in the authenticator data
	cose       []byte
	extensions []byte
	object     map[string]any                               // attestation object without authData
	statement  func(auth, clientData []byte) map[string]any // replaces attStmt
}

func (c ceremony) response(t *testing.T) Response {
	t.Helper()
	clientData, err := json.Marshal(c.client)
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(c.rp))
	auth := slices.Concat(rpHash[:], []byte{c.flags, 0, 0, 0, 0}, c.aaguid[:],
		[]byte{byte(len(c.authID) >> 8), byte(len(c.authID))}, c.authID, c.cose, c.extensions)
	c.object["authData"] = auth
	if c.statement != nil {
		c.object["attStmt"] = c.statement(auth, clientData)
	}
	return Response{ID: c.id, Attestation: encoded(t, c.object), ClientData: clientData}
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := mode.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func es256Key(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return key, encoded(t, map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
}

func ed25519Key(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, encoded(t, map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(public)})
}

// selfAttestation makes the statement of a packed self attestation.
func selfAttestation(t *testing.T, key crypto.Signer, alg int) func(auth, clientData []byte) map[string]any {
	return func(auth, clientData []byte) map[string]any {
		t.Helper()
		clientHash := sha256.Sum256(clientData)
		message, options := slices.Concat(auth, clientHash[:]), crypto.SignerOpts(crypto.Hash(0))
		if _, ok := key.(*ecdsa.PrivateKey); ok {
			digest := sha256.Sum256(message)
			message, options = digest[:], crypto.SHA256
		}
		signature, err := key.Sign(rand.Reader, message, options)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"alg": alg, "sig": signature}
	}
}

func TestRegister(t *testing.T) {
	es, esCOSE := es256Key(t)
	other, _ := es256Key(t)
	ed, edCOSE := ed25519Key(t)
	var challenge [32]byte
	rand.Read(challenge[:])
	valid := func() ceremony {
		return ceremony{
			client: map[string]any{
				"type": "webauthn.create", "origin": testOrigin, "crossOrigin": false,
				"challenge": base64.RawURLEncoding.EncodeToString(challenge[:]),
			},
			rp: testPolicy.RPID, flags: 0x45, id: []byte("synthetic credential"), authID: []byte("synthetic credential"),
			cose: esCOSE, object: map[string]any{"fmt": "none", "attStmt": map[string]any{}},
		}
	}
	packed := func(c *ceremony, key crypto.Signer, alg int) {
		c.object["fmt"] = "packed"
		c.statement = selfAttestation(t, key, alg)
	}
	extension := encoded(t, map[string]any{"credProtect": 2})

	for _, test := range []struct {
		name   string
		change func(*ceremony)
		want   Credential
	}{
		{"ES256", func(*ceremony) {}, Credential{PublicKey: esCOSE}},
		{"Ed25519", func(c *ceremony) { c.cose = edCOSE }, Credential{PublicKey: edCOSE}},
		{"can be synced", func(c *ceremony) { c.flags = 0x4d }, Credential{PublicKey: esCOSE, BackupEligible: true}},
		{"synced", func(c *ceremony) { c.flags = 0x5d }, Credential{PublicKey: esCOSE, BackupEligible: true, BackedUp: true}},
		{"extension data", func(c *ceremony) { c.flags, c.extensions = 0xc5, extension }, Credential{PublicKey: esCOSE}},
		{"unknown client data member", func(c *ceremony) { c.client["androidPackageName"] = "com.example" }, Credential{PublicKey: esCOSE}},
		{"authenticator model without attestation", func(c *ceremony) { c.aaguid[0] = 1 }, Credential{PublicKey: esCOSE}},
		{"ES256 self attestation", func(c *ceremony) { packed(c, es, -7) }, Credential{PublicKey: esCOSE}},
		{"Ed25519 self attestation", func(c *ceremony) { c.cose = edCOSE; packed(c, ed, -8) }, Credential{PublicKey: edCOSE}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := valid()
			test.change(&c)
			got, err := Register(c.response(t), challenge, testPolicy)
			if err != nil || !bytes.Equal(got.PublicKey, test.want.PublicKey) ||
				got.BackupEligible != test.want.BackupEligible || got.BackedUp != test.want.BackedUp {
				t.Fatalf("credential %+v, error %v", got, err)
			}
		})
	}

	for _, test := range []struct {
		name   string
		change func(*ceremony)
	}{
		{"assertion type", func(c *ceremony) { c.client["type"] = "webauthn.get" }},
		{"another origin", func(c *ceremony) { c.client["origin"] = "https://other.example.test" }},
		{"another challenge", func(c *ceremony) {
			c.client["challenge"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		}},
		{"no challenge", func(c *ceremony) { delete(c.client, "challenge") }},
		{"cross origin", func(c *ceremony) { c.client["crossOrigin"] = true }},
		{"embedded page", func(c *ceremony) { c.client["topOrigin"] = testOrigin }},
		{"another relying party", func(c *ceremony) { c.rp = "other.example.test" }},
		{"user not present", func(c *ceremony) { c.flags = 0x44 }},
		{"user not verified", func(c *ceremony) { c.flags = 0x41 }},
		{"no credential data flag", func(c *ceremony) { c.flags = 0x05 }},
		{"reserved flag", func(c *ceremony) { c.flags = 0x47 }},
		{"backed up but not eligible", func(c *ceremony) { c.flags = 0x55 }},
		{"another credential ID", func(c *ceremony) { c.id = []byte("synthetic credentiaL") }},
		{"shorter credential ID", func(c *ceremony) { c.id = c.id[:4] }},
		{"unflagged extension data", func(c *ceremony) { c.extensions = extension }},
		{"missing extension data", func(c *ceremony) { c.flags = 0xc5 }},
		{"unsupported key", func(c *ceremony) { c.cose = encoded(t, map[int]any{1: 3, 3: -257, -1: []byte{1}, -2: []byte{1}}) }},
		{"no key", func(c *ceremony) { c.cose = nil }},
		{"unsupported format", func(c *ceremony) { c.object["fmt"] = "fido-u2f" }},
		{"statement without a format", func(c *ceremony) { c.object["attStmt"] = map[string]any{"alg": -7} }},
		{"unknown attestation member", func(c *ceremony) { c.object["epAtt"] = true }},
		{"packed without a signature", func(c *ceremony) { c.object["fmt"] = "packed" }},
		{"self attestation by another key", func(c *ceremony) { packed(c, other, -7) }},
		{"self attestation with another algorithm", func(c *ceremony) { packed(c, es, -8) }},
		{"self attestation that names a model", func(c *ceremony) { packed(c, es, -7); c.aaguid[0] = 1 }},
		{"self attestation of other client data", func(c *ceremony) {
			packed(c, es, -7)
			sign := c.statement
			c.statement = func(auth, _ []byte) map[string]any { return sign(auth, []byte("{}")) }
		}},
		{"certificate chain", func(c *ceremony) {
			packed(c, es, -7)
			sign := c.statement
			c.statement = func(auth, clientData []byte) map[string]any {
				statement := sign(auth, clientData)
				statement["x5c"] = []any{[]byte("certificate")}
				return statement
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := valid()
			test.change(&c)
			if got, err := Register(c.response(t), challenge, testPolicy); !errors.Is(err, ErrRegistration) || got.PublicKey != nil {
				t.Fatalf("accepted as %+v, error %v", got, err)
			}
		})
	}
}
