// Package anchor adds independent witness and Bitcoin timestamp evidence to Scopex checkpoints.
package anchor

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	ed25519Cosignature = 0x04
	mldsa44Cosignature = 0x06
	maxWitnesses       = 32        // Scopex's bundle limit.
	maxWitnessNote     = 128 << 10 // Fits 16 C2SP signatures of up to nearly 5 kB each.
)

// A checkpoint contains the original, signable note body, including extensions.
type checkpoint struct {
	tlog.Head
	body   []byte
	signed []byte
	lines  []signatureLine
}

func parseCheckpoint(signed []byte) (checkpoint, error) {
	bad := errors.New("invalid checkpoint framing or body")
	if len(signed) == 0 || len(signed) > maxWitnessNote || !utf8.Valid(signed) {
		return checkpoint{}, bad
	}
	body, signatureBytes, ok := bytes.Cut(signed, []byte("\n\n"))
	if !ok {
		return checkpoint{}, bad
	}
	head := strings.Split(string(body), "\n")
	if len(head) < 3 || !validName(head[0]) {
		return checkpoint{}, bad
	}
	size, err := parseSize(head[1])
	if err != nil {
		return checkpoint{}, bad
	}
	root, ok := decodeBase64(head[2])
	if !ok || len(root) != sha256.Size {
		return checkpoint{}, bad
	}
	for _, line := range head[3:] {
		if line == "" || strings.IndexFunc(line, asciiControl) >= 0 {
			return checkpoint{}, bad
		}
	}
	lines, err := parseSignatureLines(signatureBytes)
	if err != nil {
		return checkpoint{}, err
	}
	return checkpoint{
		Head:   tlog.Head{Origin: head[0], Size: size, Root: tlog.Hash(root)},
		body:   signed[:len(body)+1],
		signed: signed,
		lines:  lines,
	}, nil
}

func parseSize(s string) (int64, error) {
	size, err := strconv.ParseInt(s, 10, 64)
	if err != nil || size < 0 || size > tlog.MaxTreeSize || strconv.FormatInt(size, 10) != s {
		return 0, errors.New("invalid tree size")
	}
	return size, nil
}

func asciiControl(r rune) bool { return r < 0x20 }

func validName(name string) bool {
	return len(name) > 0 && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.ContainsRune(name, '+') && strings.IndexFunc(name, func(r rune) bool {
		return asciiControl(r) || unicode.IsSpace(r)
	}) < 0
}

func decodeBase64(s string) ([]byte, bool) {
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	return data, err == nil && base64.StdEncoding.EncodeToString(data) == s
}

type keyIdentity struct {
	name string
	id   uint32
}

type signatureLine struct {
	keyIdentity
	value []byte // Signature bytes after the four-byte key ID.
	wire  string // Complete signature line including its newline.
}

func parseSignatureLines(wire []byte) ([]signatureLine, error) {
	bad := errors.New("invalid note signature lines")
	body, ok := strings.CutSuffix(string(wire), "\n")
	if !ok || len(wire) > maxWitnessNote {
		return nil, bad
	}
	seen := make(map[keyIdentity]bool)
	var lines []signatureLine
	for raw := range strings.SplitSeq(body, "\n") {
		line, prefixed := strings.CutPrefix(raw, "— ")
		name, encoded, separated := strings.Cut(line, " ")
		if !prefixed || !separated || !validName(name) {
			return nil, bad
		}
		value, canonical := decodeBase64(encoded)
		if !canonical || len(value) <= 4 {
			return nil, bad
		}
		key := keyIdentity{name, binary.BigEndian.Uint32(value)}
		if seen[key] {
			return nil, bad
		}
		seen[key] = true
		lines = append(lines, signatureLine{key, value[4:], raw + "\n"})
	}
	return lines, nil
}

type witnessKey struct {
	keyIdentity
	encoded []byte // C2SP algorithm identifier followed by the public key.
	verify  func(checkpoint, uint64, []byte) bool
}

func keyID(name string, encoded []byte) uint32 {
	h := sha256.Sum256(append([]byte(name+"\n"), encoded...))
	return binary.BigEndian.Uint32(h[:])
}

func parseWitnessKey(vkey string) (witnessKey, error) {
	bad := errors.New("invalid witness verifier key")
	if len(vkey) > 2048 {
		return witnessKey{}, bad
	}
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 || !validName(parts[0]) || len(parts[1]) != 8 {
		return witnessKey{}, bad
	}
	id, err := strconv.ParseUint(parts[1], 16, 32)
	pub, ok := decodeBase64(parts[2])
	if err != nil || !ok || len(pub) == 0 || keyID(parts[0], pub) != uint32(id) {
		return witnessKey{}, bad
	}
	key := witnessKey{keyIdentity: keyIdentity{parts[0], uint32(id)}, encoded: pub}
	switch pub[0] {
	case ed25519Cosignature:
		if !sig.ValidEd25519PublicKey(pub[1:]) {
			return witnessKey{}, bad
		}
		key.verify = func(cp checkpoint, at uint64, value []byte) bool {
			return ed25519.Verify(ed25519.PublicKey(pub[1:]), cosignatureMessage(pub[0], key.name, cp, at), value)
		}
	case mldsa44Cosignature:
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub[1:])
		if err != nil {
			return witnessKey{}, bad
		}
		key.verify = func(cp checkpoint, at uint64, value []byte) bool {
			return mldsa.Verify(public, cosignatureMessage(pub[0], key.name, cp, at), value, nil) == nil
		}
	default:
		return witnessKey{}, bad
	}
	return key, nil
}

func cosignatureMessage(algorithm byte, name string, cp checkpoint, at uint64) []byte {
	if algorithm == ed25519Cosignature {
		return append(fmt.Appendf(nil, "cosignature/v1\ntime %d\n", at), cp.body...)
	}
	msg := append([]byte("subtree/v1\n\x00"), byte(len(name)))
	msg = append(msg, name...)
	msg = binary.BigEndian.AppendUint64(msg, at)
	msg = append(msg, byte(len(cp.Origin)))
	msg = append(msg, cp.Origin...)
	msg = binary.BigEndian.AppendUint64(msg, 0) // Start of the checkpoint tree.
	msg = binary.BigEndian.AppendUint64(msg, uint64(cp.Size))
	return append(msg, cp.Root[:]...)
}

// WitnessSigner holds only a witness key, separate from the log and grant keys.
type WitnessSigner struct {
	key    witnessKey
	signer crypto.Signer
}

func NewWitnessSigner(name, algorithm string, seed []byte) (*WitnessSigner, error) {
	if !validName(name) || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid witness name or seed")
	}
	var signer crypto.Signer
	var encoded []byte
	switch algorithm {
	case "ed25519":
		signer = ed25519.NewKeyFromSeed(seed)
		encoded = append([]byte{ed25519Cosignature}, signer.Public().(ed25519.PublicKey)...)
	case "mldsa44":
		private, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		if err != nil {
			return nil, errors.New("could not initialise ML-DSA-44 witness key")
		}
		signer = private
		encoded = append([]byte{mldsa44Cosignature}, private.PublicKey().Bytes()...)
	default:
		return nil, errors.New("unknown witness algorithm")
	}
	key, err := parseWitnessKey(fmt.Sprintf("%s+%08x+%s", name, keyID(name, encoded), base64.StdEncoding.EncodeToString(encoded)))
	if err != nil {
		return nil, err
	}
	return &WitnessSigner{key, signer}, nil
}

func (s *WitnessSigner) VerifierKey() string {
	return fmt.Sprintf("%s+%08x+%s", s.key.name, s.key.id, base64.StdEncoding.EncodeToString(s.key.encoded))
}

func (s *WitnessSigner) sign(cp checkpoint, now time.Time) (string, error) {
	if now.Unix() < 0 {
		return "", errors.New("witness clock predates the Unix epoch")
	}
	at := uint64(now.Unix())
	msg := cosignatureMessage(s.key.encoded[0], s.key.name, cp, at)
	value, err := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return "", errors.New("could not cosign checkpoint")
	}
	wire := binary.BigEndian.AppendUint32(nil, s.key.id)
	wire = binary.BigEndian.AppendUint64(wire, at)
	wire = append(wire, value...)
	return fmt.Sprintf("— %s %s\n", s.key.name, base64.StdEncoding.EncodeToString(wire)), nil
}

// WitnessPolicy requires a quorum of independent configured witness keys.
// A zero threshold accepts a correctly formed checkpoint with zero cosignatures.
type WitnessPolicy struct {
	Require int
	Keys    []string // C2SP verifier-key strings.
}

func (p WitnessPolicy) keys() (map[keyIdentity]witnessKey, error) {
	if p.Require < 0 || p.Require > len(p.Keys) || len(p.Keys) > maxWitnesses {
		return nil, errors.New("invalid witness quorum")
	}
	keys := make(map[keyIdentity]witnessKey, len(p.Keys))
	names := make(map[string]bool)
	material := make(map[string]bool)
	for _, raw := range p.Keys {
		key, err := parseWitnessKey(raw)
		if err != nil {
			return nil, err
		}
		if names[key.name] || material[string(key.encoded)] {
			return nil, errors.New("duplicate witness name or public key")
		}
		keys[key.keyIdentity] = key
		names[key.name] = true
		material[string(key.encoded)] = true
	}
	return keys, nil
}

// Verify checks cosignatures appended to the note or carried in bundle extras.
// The caller must authenticate the checkpoint's log signature separately.
func (p WitnessPolicy) Verify(signed []byte, extras [][]byte) error {
	_, err := p.Count(signed, extras)
	return err
}

// Count makes the checks of Verify and returns how many configured witnesses signed.
func (p WitnessPolicy) Count(signed []byte, extras [][]byte) (int, error) {
	keys, err := p.keys()
	if err != nil {
		return 0, err
	}
	cp, err := parseCheckpoint(signed)
	if err != nil {
		return 0, err
	}
	if err := (tlog.Extras{Cosignatures: extras}).Validate(); err != nil {
		return 0, err
	}
	for _, wire := range extras {
		lines, err := parseSignatureLines(wire)
		if err != nil || len(lines) != 1 {
			return 0, errors.New("invalid bundle cosignature")
		}
		cp.lines = append(cp.lines, lines[0])
	}
	good := make(map[keyIdentity]bool)
	for _, line := range cp.lines {
		key, known := keys[line.keyIdentity]
		if !known {
			continue
		}
		if !verifyLine(key, cp, line) {
			return 0, errors.New("invalid cosignature from a configured witness")
		}
		good[key.keyIdentity] = true
	}
	if len(good) < p.Require {
		return 0, errors.New("witness quorum not met")
	}
	return len(good), nil
}

func verifyLine(key witnessKey, cp checkpoint, line signatureLine) bool {
	return line.keyIdentity == key.keyIdentity && len(line.value) > 8 &&
		key.verify(cp, binary.BigEndian.Uint64(line.value), line.value[8:])
}
