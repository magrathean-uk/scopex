package tlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
)

const MaxCheckpointBytes = 16 << 10
const timestampPrefix = "scopex-timestamp "

// Head describes a signed checkpoint's authenticated body.
type Head struct {
	Origin string
	Size   int64
	Root   Hash
	Time   time.Time
}

// Extras carries opaque evidence produced by anchoring integrations.
type Extras struct {
	Cosignatures   [][]byte `json:"cosignatures,omitempty"`
	TimestampProof []byte   `json:"timestamp_proof,omitempty"`
}

// Augmenter may add witness cosignatures or timestamp proof material.
// The caller supplies the signed checkpoint after releasing storage locks.
type Augmenter interface {
	Augment(ctx context.Context, signedCheckpoint []byte) (Extras, error)
}

// GenerateKey makes an Ed25519 signed-note signer and matching public verifier.
func GenerateKey(origin string) (private, public string, err error) {
	if !validOrigin(origin) {
		return "", "", errors.New("invalid log origin")
	}
	return note.GenerateKey(rand.Reader, origin)
}

// VerifierKey derives the public signed-note verifier from a local signing key.
func VerifierKey(private string) (string, error) {
	bad := errors.New("invalid log signing key")
	signer, err := note.NewSigner(private)
	if err != nil {
		return "", bad
	}
	parts := strings.SplitN(private, "+", 5)
	if len(parts) != 5 {
		return "", bad
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 1 ||
		base64.StdEncoding.EncodeToString(raw) != parts[4] {
		return "", bad
	}
	key := ed25519.NewKeyFromSeed(raw[1:])
	return note.NewEd25519VerifierKey(signer.Name(), key.Public().(ed25519.PublicKey))
}

func validOrigin(origin string) bool {
	return len(origin) <= 253 && origin != "" && grant.ValidText(origin, 253, false) &&
		!strings.ContainsRune(origin, '+') && strings.IndexFunc(origin, unicode.IsSpace) < 0
}

// NewCheckpoint computes and signs a C2SP checkpoint from one storage snapshot.
func NewCheckpoint(r Reader, origin, signerKey string, at time.Time) (Head, []byte, error) {
	if !validOrigin(origin) || !grant.ValidInstant(at) {
		return Head{}, nil, errors.New("invalid log origin or checkpoint time")
	}
	signer, err := note.NewSigner(signerKey)
	if err != nil || signer.Name() != origin {
		return Head{}, nil, errors.New("invalid log signing key")
	}
	size, err := r.LeafCount()
	if err != nil {
		return Head{}, nil, err
	}
	root, err := Root(r, size)
	if err != nil {
		return Head{}, nil, err
	}
	head := Head{Origin: origin, Size: size, Root: root, Time: at}
	body := origin + "\n" + strconv.FormatInt(size, 10) + "\n" +
		base64.StdEncoding.EncodeToString(root[:]) + "\n" + timestampPrefix + at.Format(time.RFC3339Nano) + "\n"
	signed, err := note.Sign(&note.Note{Text: body}, signer)
	if err != nil {
		return Head{}, nil, errors.New("could not sign log checkpoint")
	}
	return head, signed, nil
}

// ReadCheckpoint parses a C2SP checkpoint body without authenticating it.
// It is useful for storage routing only.
func ReadCheckpoint(signed []byte) (Head, error) {
	if len(signed) == 0 || len(signed) > MaxCheckpointBytes {
		return Head{}, errors.New("invalid signed checkpoint size")
	}
	body, signatures, ok := bytes.Cut(signed, []byte("\n\n"))
	if !ok || !canonicalNoteSignatures(signatures) {
		return Head{}, errors.New("invalid signed checkpoint framing")
	}
	return parseHead(string(body))
}

// VerifyCheckpoint authenticates the signed note using the caller's pinned
// Ed25519 verifier key and exact expected origin.
func VerifyCheckpoint(signed []byte, origin, verifierKey string) (Head, error) {
	bad := errors.New("invalid log checkpoint")
	if !validOrigin(origin) || len(verifierKey) > 512 || len(signed) == 0 || len(signed) > MaxCheckpointBytes {
		return Head{}, bad
	}
	verifier, err := note.NewVerifier(verifierKey)
	if err != nil || verifier.Name() != origin {
		return Head{}, bad
	}
	pieces := strings.SplitN(verifierKey, "+", 3)
	if len(pieces) != 3 {
		return Head{}, bad
	}
	key, err := base64.StdEncoding.Strict().DecodeString(pieces[2])
	if err != nil || len(key) != 33 || key[0] != 1 ||
		base64.StdEncoding.EncodeToString(key) != pieces[2] || !sig.ValidEd25519PublicKey(key[1:]) {
		return Head{}, bad
	}
	head, err := ReadCheckpoint(signed)
	if err != nil || head.Origin != origin {
		return Head{}, bad
	}
	if _, err := note.Open(signed, note.VerifierList(verifier)); err != nil {
		return Head{}, bad
	}
	return head, nil
}

func canonicalNoteSignatures(signatures []byte) bool {
	lines, ok := strings.CutSuffix(string(signatures), "\n")
	if !ok || lines == "" {
		return false
	}
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(lines, "\n") {
		text, ok := strings.CutPrefix(line, "— ")
		if !ok {
			return false
		}
		name, encoded, ok := strings.Cut(text, " ")
		if !ok || !validOrigin(name) {
			return false
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) <= 4 || base64.StdEncoding.EncodeToString(raw) != encoded {
			return false
		}
		id := name + " " + string(raw[:4])
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func parseHead(body string) (Head, error) {
	bad := errors.New("invalid log checkpoint body")
	lines := strings.Split(body, "\n")
	if len(lines) < 4 || !validOrigin(lines[0]) {
		return Head{}, bad
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size < 0 || size > MaxTreeSize || strconv.FormatInt(size, 10) != lines[1] {
		return Head{}, bad
	}
	digest, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(digest) != len(Hash{}) || base64.StdEncoding.EncodeToString(digest) != lines[2] {
		return Head{}, bad
	}
	var at time.Time
	found := false
	for _, extension := range lines[3:] {
		raw, ok := strings.CutPrefix(extension, timestampPrefix)
		if !ok {
			continue
		}
		if found {
			return Head{}, bad
		}
		found = true
		at, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil || at.Format(time.RFC3339Nano) != raw {
			return Head{}, bad
		}
	}
	if !grant.ValidInstant(at) {
		return Head{}, bad
	}
	root := Hash(digest)
	if size == 0 && root != Hash(canon.Sum(nil)) {
		return Head{}, bad
	}
	return Head{Origin: lines[0], Size: size, Root: root, Time: at}, nil
}

// Validate bounds opaque checkpoint evidence without assigning trust to it.
func (e Extras) Validate() error {
	if len(e.Cosignatures) > 32 || len(e.TimestampProof) > 256<<10 {
		return errors.New("checkpoint evidence exceeds size limit")
	}
	for _, signature := range e.Cosignatures {
		if len(signature) == 0 || len(signature) > MaxCheckpointBytes {
			return errors.New("invalid checkpoint cosignature size")
		}
	}
	return nil
}
