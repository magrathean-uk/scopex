package verify

import (
	"crypto/rand"

	"github.com/magrathean-uk/scopex/internal/sig"
)

// TesterNonce is a single-use challenge retained by the verifier.
type TesterNonce [32]byte

// TesterProof carries the verifier's expected nonce and the tester's response.
// A transport must obtain ExpectedNonce independently of the response.
type TesterProof struct {
	ExpectedNonce TesterNonce
	Signature     []byte
}

// NewTesterNonce generates a fresh, cryptographically random challenge.
func NewTesterNonce() (TesterNonce, error) {
	var nonce TesterNonce
	_, err := rand.Read(nonce[:])
	return nonce, err
}

// TesterMessage is the exact domain-separated byte string the tester signs.
func TesterMessage(nonce TesterNonce) []byte {
	return append([]byte("scopex tester proof v1\x00"), nonce[:]...)
}

// VerifyTesterProof verifies the response for the challenge retained by the verifier.
func VerifyTesterProof(publicKey []byte, proof TesterProof) bool {
	return proof.ExpectedNonce != (TesterNonce{}) &&
		sig.VerifyEd25519(publicKey, TesterMessage(proof.ExpectedNonce), proof.Signature)
}
