package tlog

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/bits"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
)

type testLog struct {
	leaves [][]byte
	hashes []Hash
}

func (l *testLog) LeafCount() (int64, error) { return int64(len(l.leaves)), nil }
func (l *testLog) Leaf(index int64) ([]byte, error) {
	if index < 0 || index >= int64(len(l.leaves)) {
		return nil, errors.New("no such leaf")
	}
	return l.leaves[index], nil
}
func (l *testLog) ReadHashes(indices []int64) ([]Hash, error) {
	result := make([]Hash, 0, len(indices))
	for _, i := range indices {
		if i < 0 || i >= int64(len(l.hashes)) {
			return nil, errors.New("no such hash")
		}
		result = append(result, l.hashes[i])
	}
	return result, nil
}
func (l *testLog) AppendLeaf(index int64, leaf []byte, hashes []Hash) error {
	if index != int64(len(l.leaves)) {
		return errors.New("wrong append index")
	}
	l.leaves = append(l.leaves, leaf)
	l.hashes = append(l.hashes, hashes...)
	return nil
}

func referenceRoot(leaves [][]byte) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return sha256.Sum256(append([]byte{0}, leaves[0]...))
	default:
		k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
		left, right := referenceRoot(leaves[:k]), referenceRoot(leaves[k:])
		return referenceParent(left, right)
	}
}

func referenceParent(left, right Hash) Hash {
	pair := [65]byte{1}
	copy(pair[1:33], left[:])
	copy(pair[33:], right[:])
	return sha256.Sum256(pair[:])
}

func referenceInclusion(leaves [][]byte, index int) []Hash {
	if len(leaves) == 1 {
		return nil
	}
	k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	if index < k {
		return append(referenceInclusion(leaves[:k], index), referenceRoot(leaves[k:]))
	}
	return append(referenceInclusion(leaves[k:], index-k), referenceRoot(leaves[:k]))
}

func referenceConsistency(leaves [][]byte, from int, includeOld bool) []Hash {
	if from == len(leaves) {
		if includeOld {
			return nil
		}
		return []Hash{referenceRoot(leaves)}
	}
	k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	if from <= k {
		return append(referenceConsistency(leaves[:k], from, includeOld), referenceRoot(leaves[k:]))
	}
	return append(referenceConsistency(leaves[k:], from-k, false), referenceRoot(leaves[:k]))
}

func TestProofsAgainstIndependentTree(t *testing.T) {
	var log testLog
	var entries []Entry
	for i := range 41 {
		e := Entry{Type: OrgRegister, OrgID: fmt.Sprintf("org-%d", i),
			Domains: []string{"example.test"}, Method: OIDCTenant, Level: Tenant,
			EvidenceDigest: canon.Sum([]byte{byte(i)}),
		}
		index, err := Append(&log, e)
		if err != nil || index != int64(i) {
			t.Fatalf("append %d: %d, %v", i, index, err)
		}
		entries = append(entries, e)
	}
	for size := 0; size <= len(entries); size++ {
		leaves := log.leaves[:size]
		newHead := Head{Origin: "test", Size: int64(size), Root: referenceRoot(leaves)}
		got, err := Root(&log, int64(size))
		if err != nil || got != newHead.Root {
			t.Fatalf("root size %d: %v", size, err)
		}
		for index := range size {
			got, err := ProveInclusion(&log, int64(size), int64(index))
			if err != nil || VerifyInclusion(newHead, entries[index], got) != nil {
				t.Fatalf("inclusion size %d index %d: %v", size, index, err)
			}
			want := referenceInclusion(leaves, index)
			checkHashes(t, got.Hashes, want)
			if len(got.Hashes) != 0 {
				got.Hashes[0][0] ^= 1
				if VerifyInclusion(newHead, entries[index], got) == nil {
					t.Fatal("accepted a tampered inclusion proof")
				}
			}
		}
		for from := 0; from <= size; from++ {
			oldHead := Head{Origin: "test", Size: int64(from), Root: referenceRoot(leaves[:from])}
			got, err := ProveConsistency(&log, int64(from), int64(size))
			if err != nil || VerifyConsistency(oldHead, newHead, got) != nil {
				t.Fatalf("consistency %d to %d: %v", from, size, err)
			}
			if from != 0 && from != size {
				checkHashes(t, got.Hashes, referenceConsistency(leaves, from, true))
				got.Hashes[0][0] ^= 1
				if VerifyConsistency(oldHead, newHead, got) == nil {
					t.Fatal("accepted a tampered consistency proof")
				}
			}
		}
	}
}

func checkHashes(t *testing.T, got, want []Hash) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("proof length %d, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("proof element %d differs from reference (length %d)", i, len(got))
		}
	}
}

func TestSignedCheckpoint(t *testing.T) {
	private, public, err := GenerateKey("log.example/test")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	want, signed, err := NewCheckpoint(&testLog{}, "log.example/test", private, at)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyCheckpoint(signed, want.Origin, public)
	if err != nil || got != want {
		t.Fatalf("checkpoint verification: %+v %v", got, err)
	}
	_, wrong, err := GenerateKey(want.Origin)
	if err != nil {
		t.Fatal(err)
	}
	// Signed-note signatures end in base64 padding. Flip one unused pad bit.
	malleable := bytes.Clone(signed)
	i := len(malleable) - 3
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	pos := bytes.IndexByte([]byte(alphabet), malleable[i])
	if malleable[i+1] != '=' || pos < 0 || pos&3 != 0 {
		t.Fatal("bad signed-note test vector")
	}
	malleable[i] = alphabet[pos+1]
	raw, err := base64.StdEncoding.DecodeString(string(malleable[bytes.LastIndexByte(malleable, ' ')+1 : len(malleable)-1]))
	if err != nil || len(raw) != 68 {
		t.Fatal("pad-bit mutation did not retain a decodable signature")
	}
	for _, tc := range []struct {
		data        []byte
		origin, key string
	}{
		{malleable, want.Origin, public},
		{signed, "log.example/other", public},
		{signed, want.Origin, wrong},
		{bytes.Replace(signed, []byte("T12:"), []byte("T13:"), 1), want.Origin, public},
		{bytes.Replace(signed, []byte("log.example/test"), []byte("log.example/evil"), 1), want.Origin, public},
	} {
		if _, err := VerifyCheckpoint(tc.data, tc.origin, tc.key); err == nil {
			t.Error("accepted a checkpoint with wrong key, origin or signature")
		}
	}
}

// The note package signs with ML-DSA-44 keys too, but a log key is Ed25519 only.
func TestMLDSALogKeyRefused(t *testing.T) {
	const origin = "log.example/test"
	seed := bytes.Repeat([]byte{7}, mldsa.PrivateKeySize)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	const algorithm = 6
	id := sha256.Sum256(append([]byte(origin+"\n"), append([]byte{algorithm}, key.PublicKey().Bytes()...)...))
	private := fmt.Sprintf("PRIVATE+KEY+%s+%x+%s", origin, id[:4],
		base64.StdEncoding.EncodeToString(append([]byte{algorithm}, seed...)))
	if _, err := note.NewSigner(private); err != nil {
		t.Fatalf("the test key is not a usable note key: %v", err)
	}
	if public, err := VerifierKey(private); err == nil {
		t.Errorf("derived the log key %q from an ML-DSA key", public)
	}
	at := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, _, err := NewCheckpoint(&testLog{}, origin, private, at); err == nil {
		t.Error("signed a checkpoint with an ML-DSA key")
	}
}
