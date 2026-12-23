package verify

import (
	"crypto/rand"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
)

// TesterNonce is a single-use challenge retained by the verifier.
type TesterNonce [32]byte

// LocalAudience is the audience when one process makes and checks the proof.
const LocalAudience = "local"

// TesterProof carries the verifier's own challenge and the tester's response.
// A transport must obtain ExpectedNonce and Audience independently of the
// response: Audience is the public origin of the verifier itself.
type TesterProof struct {
	ExpectedNonce TesterNonce
	Audience      string
	Signature     []byte
}

// NewTesterNonce generates a fresh, cryptographically random challenge.
func NewTesterNonce() (TesterNonce, error) {
	var nonce TesterNonce
	_, err := rand.Read(nonce[:])
	return nonce, err
}

// TesterMessage is the exact domain-separated byte string the tester signs. It
// names the verifier, the grant and the target, so that a server which passes a
// challenge on cannot use the response for anything else. Each side builds it
// from its own values. It is nil when a value cannot be encoded.
func TesterMessage(nonce TesterNonce, audience string, grantDigest canon.Digest, target string) []byte {
	data, err := canon.Marshal(struct {
		Audience    string       `json:"audience"`
		GrantDigest canon.Digest `json:"grant_digest"`
		Nonce       TesterNonce  `json:"nonce"`
		Target      string       `json:"target"`
	}{audience, grantDigest, nonce, target})
	if err != nil {
		return nil
	}
	return append([]byte("scopex tester proof v2\x00"), data...)
}

// VerifyTesterProof verifies the response for the challenge retained by the
// verifier, the grant it is checking and the exact target it was asked about.
func VerifyTesterProof(publicKey []byte, proof TesterProof, grantDigest canon.Digest, target string) bool {
	message := TesterMessage(proof.ExpectedNonce, proof.Audience, grantDigest, target)
	return proof.ExpectedNonce != (TesterNonce{}) && proof.Audience != "" && message != nil &&
		sig.VerifyEd25519(publicKey, message, proof.Signature)
}
