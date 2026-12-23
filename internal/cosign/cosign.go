// Package cosign makes and checks C2SP witness cosignatures on log checkpoints.
// It needs no database, so a program that only verifies can use it.
package cosign

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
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
	MaxWitnesses       = 32           // Scopex's bundle limit.
	MaxNote            = 128 << 10    // Fits 16 C2SP signatures of up to nearly 5 kB each.
	maxTime            = 253402300799 // The last second of the year 9999, the latest time that JSON can carry.
)

// Checkpoint contains the original, signable note body, including extensions.
// Head.Time is not set: a witness does not read the log's own time.
type Checkpoint struct {
	tlog.Head
	Body   []byte
	Signed []byte
	lines  []SignatureLine
}

// ParseCheckpoint reads a signed note without authenticating it.
func ParseCheckpoint(signed []byte) (Checkpoint, error) {
	bad := errors.New("invalid checkpoint framing or body")
	if len(signed) == 0 || len(signed) > MaxNote || !utf8.Valid(signed) {
		return Checkpoint{}, bad
	}
	body, signatureBytes, ok := bytes.Cut(signed, []byte("\n\n"))
	if !ok {
		return Checkpoint{}, bad
	}
	head := strings.Split(string(body), "\n")
	if len(head) < 3 || !ValidName(head[0]) {
		return Checkpoint{}, bad
	}
	size, err := ParseSize(head[1])
	if err != nil {
		return Checkpoint{}, bad
	}
	root, ok := DecodeBase64(head[2])
	if !ok || len(root) != sha256.Size {
		return Checkpoint{}, bad
	}
	for _, line := range head[3:] {
		if line == "" || strings.IndexFunc(line, asciiControl) >= 0 {
			return Checkpoint{}, bad
		}
	}
	lines, err := ParseSignatureLines(signatureBytes)
	if err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{
		Head:   tlog.Head{Origin: head[0], Size: size, Root: tlog.Hash(root)},
		Body:   signed[:len(body)+1],
		Signed: signed,
		lines:  lines,
	}, nil
}

// ParseSize reads a tree size in its one canonical decimal form.
func ParseSize(s string) (int64, error) {
	size, err := strconv.ParseInt(s, 10, 64)
	if err != nil || size < 0 || size > tlog.MaxTreeSize || strconv.FormatInt(size, 10) != s {
		return 0, errors.New("invalid tree size")
	}
	return size, nil
}

func asciiControl(r rune) bool { return r < 0x20 }

// ValidName reports whether a string can name a signed-note key.
func ValidName(name string) bool {
	return len(name) > 0 && len(name) <= 255 && utf8.ValidString(name) &&
		!strings.ContainsRune(name, '+') && strings.IndexFunc(name, func(r rune) bool {
		return asciiControl(r) || unicode.IsSpace(r)
	}) < 0
}

// DecodeBase64 accepts only the canonical padded form.
func DecodeBase64(s string) ([]byte, bool) {
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	return data, err == nil && base64.StdEncoding.EncodeToString(data) == s
}

// KeyIdentity is what a signature line says about its key.
type KeyIdentity struct {
	Name string
	ID   uint32
}

// SignatureLine is one line of a signed note. Nothing about it is verified.
type SignatureLine struct {
	KeyIdentity
	Wire  string // Complete signature line including its newline.
	value []byte // Signature bytes after the four-byte key ID.
}

// ParseSignatureLines reads the lines below the body of a signed note.
func ParseSignatureLines(wire []byte) ([]SignatureLine, error) {
	bad := errors.New("invalid note signature lines")
	body, ok := strings.CutSuffix(string(wire), "\n")
	if !ok || len(wire) > MaxNote {
		return nil, bad
	}
	seen := make(map[KeyIdentity]bool)
	var lines []SignatureLine
	for raw := range strings.SplitSeq(body, "\n") {
		line, prefixed := strings.CutPrefix(raw, "— ")
		name, encoded, separated := strings.Cut(line, " ")
		if !prefixed || !separated || !ValidName(name) {
			return nil, bad
		}
		value, canonical := DecodeBase64(encoded)
		if !canonical || len(value) <= 4 {
			return nil, bad
		}
		key := KeyIdentity{name, binary.BigEndian.Uint32(value)}
		if seen[key] {
			return nil, bad
		}
		seen[key] = true
		lines = append(lines, SignatureLine{key, raw + "\n", value[4:]})
	}
	return lines, nil
}

// Key is the public half of a witness key.
type Key struct {
	KeyIdentity
	encoded []byte // C2SP algorithm identifier followed by the public key.
	verify  func(Checkpoint, uint64, []byte) bool
}

func keyID(name string, encoded []byte) uint32 {
	h := sha256.Sum256(append([]byte(name+"\n"), encoded...))
	return binary.BigEndian.Uint32(h[:])
}

// ParseKey reads a C2SP cosignature verifier key.
func ParseKey(vkey string) (Key, error) {
	bad := errors.New("invalid witness verifier key")
	if len(vkey) > 2048 {
		return Key{}, bad
	}
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 || !ValidName(parts[0]) || len(parts[1]) != 8 {
		return Key{}, bad
	}
	id, err := strconv.ParseUint(parts[1], 16, 32)
	pub, ok := DecodeBase64(parts[2])
	if err != nil || !ok || len(pub) == 0 || keyID(parts[0], pub) != uint32(id) {
		return Key{}, bad
	}
	key := Key{KeyIdentity: KeyIdentity{parts[0], uint32(id)}, encoded: pub}
	switch pub[0] {
	case ed25519Cosignature:
		if !sig.ValidEd25519PublicKey(pub[1:]) {
			return Key{}, bad
		}
		key.verify = func(cp Checkpoint, at uint64, value []byte) bool {
			return ed25519.Verify(ed25519.PublicKey(pub[1:]), cosignatureMessage(pub[0], key.Name, cp, at), value)
		}
	case mldsa44Cosignature:
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub[1:])
		if err != nil {
			return Key{}, bad
		}
		key.verify = func(cp Checkpoint, at uint64, value []byte) bool {
			return mldsa.Verify(public, cosignatureMessage(pub[0], key.Name, cp, at), value, nil) == nil
		}
	default:
		return Key{}, bad
	}
	return key, nil
}

func cosignatureMessage(algorithm byte, name string, cp Checkpoint, at uint64) []byte {
	if algorithm == ed25519Cosignature {
		return append(fmt.Appendf(nil, "cosignature/v1\ntime %d\n", at), cp.Body...)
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

// Signer holds only a witness key, separate from the log and grant keys.
type Signer struct {
	Key
	signer crypto.Signer
}

func NewSigner(name, algorithm string, seed []byte) (*Signer, error) {
	if !ValidName(name) || len(seed) != ed25519.SeedSize {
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
	key, err := ParseKey(fmt.Sprintf("%s+%08x+%s", name, keyID(name, encoded), base64.StdEncoding.EncodeToString(encoded)))
	if err != nil {
		return nil, err
	}
	return &Signer{key, signer}, nil
}

func (s *Signer) VerifierKey() string {
	return fmt.Sprintf("%s+%08x+%s", s.Name, s.ID, base64.StdEncoding.EncodeToString(s.encoded))
}

// Sign returns a complete signature line for a checkpoint that the caller has checked.
func (s *Signer) Sign(cp Checkpoint, now time.Time) (string, error) {
	if now.Unix() < 0 {
		return "", errors.New("witness clock predates the Unix epoch")
	}
	at := uint64(now.Unix())
	msg := cosignatureMessage(s.encoded[0], s.Name, cp, at)
	value, err := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return "", errors.New("could not cosign checkpoint")
	}
	wire := binary.BigEndian.AppendUint32(nil, s.ID)
	wire = binary.BigEndian.AppendUint64(wire, at)
	wire = append(wire, value...)
	return fmt.Sprintf("— %s %s\n", s.Name, base64.StdEncoding.EncodeToString(wire)), nil
}

// Policy requires a quorum of independent configured witness keys.
type Policy struct {
	Keys    []string // C2SP verifier-key strings.
	Require int      // How many of them must have cosigned. Zero means all of them.
}

// ParseKeys checks the policy itself and returns its keys. Without at least one
// key and a quorum it is an error, so that a policy left empty accepts nothing.
func (p Policy) ParseKeys() (map[KeyIdentity]Key, error) {
	if len(p.Keys) == 0 || p.Require < 0 || p.Require > len(p.Keys) || len(p.Keys) > MaxWitnesses {
		return nil, fmt.Errorf("a witness quorum needs 1 to %d witness keys and must not exceed their number", MaxWitnesses)
	}
	keys := make(map[KeyIdentity]Key, len(p.Keys))
	names := make(map[string]bool)
	material := make(map[string]bool)
	for _, raw := range p.Keys {
		key, err := ParseKey(raw)
		if err != nil {
			return nil, err
		}
		if names[key.Name] || material[string(key.encoded)] {
			return nil, errors.New("duplicate witness name or public key")
		}
		keys[key.KeyIdentity] = key
		names[key.Name] = true
		material[string(key.encoded)] = true
	}
	return keys, nil
}

// Cosignature is a verified statement of one configured witness: at this time,
// this tree extended everything it had accepted from the log before.
type Cosignature struct {
	Witness string    `json:"witness"`
	Time    time.Time `json:"time"`
}

// Verify checks cosignatures appended to the note or carried in bundle extras.
// It returns those of the configured witnesses, the most recent first, and
// requires the quorum. The caller must authenticate the checkpoint's log
// signature separately.
func (p Policy) Verify(checkpoint []byte, cosignatures [][]byte) ([]Cosignature, error) {
	keys, err := p.ParseKeys()
	if err != nil {
		return nil, err
	}
	cp, err := ParseCheckpoint(checkpoint)
	if err != nil {
		return nil, err
	}
	if err := (tlog.Extras{Cosignatures: cosignatures}).Validate(); err != nil {
		return nil, err
	}
	for _, wire := range cosignatures {
		lines, err := ParseSignatureLines(wire)
		if err != nil || len(lines) != 1 {
			return nil, errors.New("invalid bundle cosignature")
		}
		cp.lines = append(cp.lines, lines[0])
	}
	latest := make(map[KeyIdentity]time.Time)
	for _, line := range cp.lines {
		key, known := keys[line.KeyIdentity]
		if !known {
			continue
		}
		at, ok := key.Verify(cp, line)
		if !ok {
			return nil, errors.New("invalid cosignature from a configured witness")
		}
		if at.After(latest[key.KeyIdentity]) {
			latest[key.KeyIdentity] = at
		}
	}
	if len(latest) < p.quorum() {
		return nil, errors.New("witness quorum not met")
	}
	good := make([]Cosignature, 0, len(latest))
	for key, at := range latest {
		good = append(good, Cosignature{key.Name, at})
	}
	slices.SortFunc(good, func(a, b Cosignature) int {
		return cmp.Or(b.Time.Compare(a.Time), cmp.Compare(a.Witness, b.Witness))
	})
	return good, nil
}

// VerifyWitnesses makes the checks of Verify and returns the time to judge the
// age of the quorum by: the latest time for which a whole quorum signed then or
// later. One witness that signs today cannot make older ones look recent.
//
// The times are the witnesses' own. An ML-DSA cosignature covers the size and
// root of the tree but not the time that the log wrote into the checkpoint, so
// this time, and not the log's, shows how old the tree is.
func (p Policy) VerifyWitnesses(checkpoint []byte, cosignatures [][]byte) (cosignedBy time.Time, err error) {
	good, err := p.Verify(checkpoint, cosignatures)
	if err != nil {
		return time.Time{}, err
	}
	return p.QuorumTime(good), nil
}

// QuorumTime is the time that VerifyWitnesses returns, for a result of Verify.
func (p Policy) QuorumTime(good []Cosignature) time.Time { return good[p.quorum()-1].Time }

func (p Policy) quorum() int {
	if p.Require == 0 {
		return len(p.Keys)
	}
	return p.Require
}

// Verify checks one signature line and returns the time that the witness signed.
func (k Key) Verify(cp Checkpoint, line SignatureLine) (time.Time, bool) {
	if line.KeyIdentity != k.KeyIdentity || len(line.value) <= 8 {
		return time.Time{}, false
	}
	at := binary.BigEndian.Uint64(line.value)
	if at > maxTime || !k.verify(cp, at, line.value[8:]) {
		return time.Time{}, false
	}
	return time.Unix(int64(at), 0).UTC(), true
}
