package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// A witness that lost its state could cosign a fork, so it must not start anew
// unless the operator says that the identity is new.
func TestWitnessNeedsItsState(t *testing.T) {
	dir := t.TempDir()
	seed, state := filepath.Join(dir, "witness.seed"), filepath.Join(dir, "witness.sqlite")
	stdout := os.Stdout
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	os.Stdout = null
	err = run(t.Context(), []string{"keygen", "--name", "witness.example.test", "--algorithm", "ed25519", "--seed-file", seed})
	os.Stdout = stdout
	if err != nil {
		t.Fatal(err)
	}
	_, logKey, err := note.GenerateKey(io.Reader(zeros{}), "log.example.test")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--name", "witness.example.test", "--algorithm", "ed25519", "--seed-file", seed,
		"--state", state, "--log-public-key", logKey, "--listen", "127.0.0.1:0"}
	if err := run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "state file is missing") {
		t.Fatalf("started without its state: %v", err)
	}
	if _, err := os.Lstat(state); !os.IsNotExist(err) {
		t.Fatalf("a refused start left a state file: %v", err)
	}
	for _, start := range [][]string{append(args, "--init-state"), args} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := run(ctx, start)
		cancel()
		if err != nil {
			t.Fatalf("%v: %v", start[len(start)-1], err)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
