package cosign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/tlog"
)

const logOrigin = "example.test/scopex"

var testTime = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func testSigner(t *testing.T, name, algorithm string) *Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("test witness " + name))
	signer, err := NewSigner(name, algorithm, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// testCheckpoint is one tree with a time of the log's choice. A policy does not
// check the log's own signature, so any line will do.
func testCheckpoint(t *testing.T, at time.Time) Checkpoint {
	t.Helper()
	root := sha256.Sum256([]byte("root"))
	cp, err := ParseCheckpoint(fmt.Appendf(nil, "%s\n42\n%s\nscopex-timestamp %s\n\n— %s %s\n", logOrigin,
		base64.StdEncoding.EncodeToString(root[:]), at.Format(time.RFC3339), logOrigin, base64.StdEncoding.EncodeToString(make([]byte, 68))))
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// The log can write a new time into a checkpoint of an old tree and keep the
// ML-DSA cosignatures. The witness's own time must then show the age.
func TestRedatedCheckpointShowsWitnessTime(t *testing.T) {
	old, redated := testCheckpoint(t, testTime), testCheckpoint(t, testTime.Add(30*24*time.Hour))
	for _, algorithm := range []string{"mldsa44", "ed25519"} {
		signer := testSigner(t, "witness.example/one", algorithm)
		line, err := signer.Sign(old, testTime)
		if err != nil {
			t.Fatal(err)
		}
		policy := Policy{Keys: []string{signer.VerifierKey()}}
		at, err := policy.VerifyWitnesses(redated.Signed, [][]byte{[]byte(line)})
		if algorithm == "ed25519" {
			if err == nil {
				t.Fatal("an Ed25519 cosignature passed for a re-dated checkpoint")
			}
			continue
		}
		if err != nil || !at.Equal(testTime) {
			t.Fatalf("witness time %s, %v", at, err)
		}
	}
}

func TestPolicyQuorum(t *testing.T) {
	cp := testCheckpoint(t, testTime)
	var keys []string
	var lines [][]byte
	for i, name := range []string{"witness.example/one", "witness.example/two", "witness.example/three"} {
		signer := testSigner(t, name, "ed25519")
		line, err := signer.Sign(cp, testTime.Add(time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		keys, lines = append(keys, signer.VerifierKey()), append(lines, []byte(line))
	}
	for _, test := range []struct {
		name  string
		keys  []string
		quota int
		lines [][]byte
		hours int // After testTime; -1 for an error.
	}{
		{"one of three takes the latest", keys, 1, lines, 2},
		{"two of three", keys, 2, lines, 1},
		{"all: one recent witness does not hide old ones", keys, 3, lines, 0},
		{"no number means all", keys, 0, lines, 0},
		{"no number and one missing", keys, 0, lines[:2], -1},
		{"quorum not met", keys, 2, lines[:1], -1},
		{"no keys", nil, 0, lines, -1},
		{"quorum above the number of keys", keys, 4, lines, -1},
		{"negative quorum", keys, -1, lines, -1},
	} {
		at, err := Policy{Keys: test.keys, Require: test.quota}.VerifyWitnesses(cp.Signed, test.lines)
		if test.hours < 0 {
			if err == nil {
				t.Errorf("%s: accepted", test.name)
			}
			continue
		}
		if err != nil || !at.Equal(testTime.Add(time.Duration(test.hours)*time.Hour)) {
			t.Errorf("%s: %s, %v", test.name, at, err)
		}
	}
}

func TestC2SPCosignatureEncoding(t *testing.T) {
	const name = "witness.example/vector"
	cp := Checkpoint{Head: tlog.Head{Origin: logOrigin, Size: 42, Root: sha256.Sum256([]byte("root"))}}
	cp.Body = fmt.Appendf(nil, "%s\n42\n%s\nscopex-timestamp 2026-12-05T10:00:00Z\n",
		logOrigin, base64.StdEncoding.EncodeToString(cp.Root[:]))
	for _, algorithm := range []string{"ed25519", "mldsa44"} {
		t.Run(algorithm, func(t *testing.T) {
			signer := testSigner(t, name, algorithm)
			line, err := signer.Sign(cp, testTime)
			if err != nil {
				t.Fatal(err)
			}
			_, encoded, _ := strings.Cut(strings.TrimPrefix(strings.TrimSuffix(line, "\n"), "— "), " ")
			wire, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || len(wire) <= 12 {
				t.Fatal("invalid C2SP signature line")
			}
			vkey := strings.SplitN(signer.VerifierKey(), "+", 3)
			public, err := base64.StdEncoding.DecodeString(vkey[2])
			if err != nil {
				t.Fatal(err)
			}
			id := sha256.Sum256(append([]byte(name+"\n"), public...))
			if !bytes.Equal(wire[:4], id[:4]) || vkey[1] != fmt.Sprintf("%x", id[:4]) {
				t.Fatal("invalid C2SP key identifier")
			}
			at := binary.BigEndian.Uint64(wire[4:12])
			if at != uint64(testTime.Unix()) {
				t.Fatal("timestamp is not an 8-byte epoch value")
			}
			switch algorithm {
			case "ed25519":
				input := fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", at, cp.Body)
				if public[0] != 4 || !ed25519.Verify(public[1:], input, wire[12:]) {
					t.Fatal("invalid C2SP timestamped Ed25519 message")
				}
			case "mldsa44":
				var input bytes.Buffer
				input.WriteString("subtree/v1\n\x00")
				input.WriteByte(byte(len(name)))
				input.WriteString(name)
				_ = binary.Write(&input, binary.BigEndian, at)
				input.WriteByte(byte(len(logOrigin)))
				input.WriteString(logOrigin)
				_ = binary.Write(&input, binary.BigEndian, [2]uint64{0, 42})
				input.Write(cp.Root[:])
				pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), public[1:])
				if err != nil || public[0] != 6 || mldsa.Verify(pub, input.Bytes(), wire[12:], nil) != nil {
					t.Fatal("invalid C2SP ML-DSA-44 subtree message")
				}
			}
		})
	}
}
