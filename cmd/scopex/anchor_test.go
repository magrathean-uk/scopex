package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// timestampProof is a detached proof whose only step is a Bitcoin attestation of
// the checkpoint digest itself, with the header that confirms it.
func timestampProof(checkpoint []byte, height uint32, at time.Time) (proof []byte, header string) {
	digest := sha256.Sum256(checkpoint)
	proof = append([]byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"), digest[:]...)
	proof = append(proof, "\x00\x05\x88\x96\x0d\x73\xd7\x19\x01"...)
	payload := binary.AppendUvarint(nil, uint64(height))
	proof = append(append(proof, byte(len(payload))), payload...)
	var raw [80]byte
	copy(raw[36:68], digest[:])
	binary.LittleEndian.PutUint32(raw[68:72], uint32(at.Unix()))
	return proof, hex.EncodeToString(raw[:])
}

func TestAnchorVerifyOutcomes(t *testing.T) {
	const height = 850000
	dir := t.TempDir()
	db := filepath.Join(dir, "log.sqlite")
	private, public, err := tlog.GenerateKey("log.example.test")
	if err != nil {
		t.Fatal(err)
	}
	_, otherLog, err := tlog.GenerateKey("log.example.test")
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("witness"))
	witness, err := cosign.NewSigner("witness.example.test", "mldsa44", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	absent, err := cosign.NewSigner("absent.example.test", "ed25519", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	// The log dates the checkpoint now, but the witness saw the tree two days ago.
	now := time.Now().UTC().Truncate(time.Second)
	witnessed := now.Add(-48 * time.Hour)
	s, err := store.OpenSQLite(t.Context(), db, store.Create)
	if err != nil {
		t.Fatal(err)
	}
	var header string
	err = s.Update(t.Context(), func(w store.Writer) error {
		_, signed, err := tlog.NewCheckpoint(w, "log.example.test", private, now)
		if err != nil {
			return err
		}
		cp, err := cosign.ParseCheckpoint(signed)
		if err != nil {
			return err
		}
		line, err := witness.Sign(cp, witnessed)
		if err != nil {
			return err
		}
		extras := tlog.Extras{Cosignatures: [][]byte{[]byte(line)}}
		extras.TimestampProof, header = timestampProof(signed, height, now.Add(3*time.Hour))
		return w.SaveCheckpoint(signed, extras)
	})
	if err := errors.Join(err, s.Close()); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	block := []string{"-header", write("header", header), "-height", strconv.Itoa(height)}
	wrongBlock := []string{"-header", write("wrong", strings.Repeat("00", 80)), "-height", strconv.Itoa(height)}
	otherHeight := []string{"-header", block[1], "-height", strconv.Itoa(height + 1)}
	cosigned := []string{"-witness-key", witness.VerifierKey()}
	with := func(parts ...[]string) (args []string) {
		for _, part := range parts {
			args = append(args, part...)
		}
		return args
	}
	source, pinned := []string{"-db", db}, []string{"-log-public-key", public}
	for _, test := range []struct {
		name string
		args []string
		code int
		want string // In the result, or on standard error for status 2.
	}{
		{"witnesses", with(source, pinned, cosigned), 0, `"witness_time":"` + witnessed.Format(time.RFC3339) + `"`},
		{"witnesses and Bitcoin", with(source, pinned, cosigned, block), 0, `"status":"verified"`},
		{"witness age allowed", with(source, pinned, cosigned, []string{"-max-witness-age", "49h"}), 0, `"status":"verified"`},
		{"witness too old", with(source, pinned, cosigned, []string{"-max-witness-age", "24h"}), 1, `"witnesses":"failed"`},
		{"witness missing", with(source, pinned, cosigned, []string{"-witness-key", absent.VerifierKey()}), 1, `"reason":"witness quorum not met"`},
		{"block too late", with(source, pinned, block, []string{"-max-delay", "1h"}), 1, `"bitcoin":"failed"`},
		{"block does not match", with(source, pinned, wrongBlock), 1, `"status":"invalid"`},
		{"another log key", with(source, []string{"-log-public-key", otherLog}, cosigned), 1, `"log_signature":"failed"`},
		{"not a bundle", with([]string{"-bundle", write("bundle", "{}")}, pinned, cosigned), 1, `"log_signature":"not checked"`},
		{"missing bundle", with([]string{"-bundle", filepath.Join(dir, "none")}, pinned, cosigned), 2, "could not read"},
		{"header for another block", with(source, pinned, otherHeight), 2, "the proof names block 850000"},
		{"unusable log key", with(source, []string{"-log-public-key", "x"}, cosigned), 2, "invalid Ed25519 log public key"},
		{"unusable witness key", with(source, pinned, []string{"-witness-key", "x"}), 2, "invalid witness verifier key"},
		{"empty witness key", with(source, pinned, block, []string{"-witness-key", ""}), 2, "flag -witness-key needs a value"},
		{"unreachable explorer", with(source, pinned, []string{"-explorer", "http://127.0.0.1:1"}), 2, "Bitcoin header lookup failed"},
		{"age without witnesses", with(source, pinned, block, []string{"-max-witness-age", "1h"}), 2, "--max-witness-age needs"},
	} {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(append([]string{"--json", "anchor", "verify"}, test.args...)...)
			output, silent := stdout, stderr
			if test.code == 2 {
				output, silent = stderr, stdout
			}
			if code != test.code || !strings.Contains(output, test.want) || silent != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
	// The plain text carries the witness's time as well.
	_, stdout, _ := runCLI(append([]string{"anchor", "verify"}, with(source, pinned, cosigned)...)...)
	if !strings.HasPrefix(stdout, "witness quorum verified\n") || !strings.Contains(stdout, "witness.example.test at "+witnessed.Format(time.RFC3339)) {
		t.Fatalf("text result: %q", stdout)
	}
}
