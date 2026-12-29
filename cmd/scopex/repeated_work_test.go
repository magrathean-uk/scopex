package main

import (
	"io"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// The proof is made over the digest that decoding gives, without another pass
// over the grant.
func TestLocalProofReusesTheDigest(t *testing.T) {
	w := newWorkspace(t)
	key, err := privateEd(w.path("tester.key"))
	if err != nil {
		t.Fatal(err)
	}
	wire := w.read("bundle.json")
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := localProof(key, wire, testTarget)
	if err != nil || !verify.VerifyTesterProof(w.publicKey("tester.pub"), *proof, w.digest("grant.json"), testTarget) {
		t.Fatalf("the proof does not verify: %v", err)
	}
	if proof, err := localProof(key, wire[1:], testTarget); proof != nil || err != nil {
		t.Errorf("a bundle that does not decode: %v, %v", proof, err)
	}

	decode := testing.AllocsPerRun(50, func() { bundle.Decode(wire) })
	digest := testing.AllocsPerRun(50, func() { b.Grant.Digest() })
	prove := testing.AllocsPerRun(50, func() { localProof(key, wire, testTarget) })
	if prove >= decode+digest {
		t.Errorf("%v allocations: decoding takes %v and a second digest %v", prove, decode, digest)
	}
}

// The proof is JSON anyway, so --json changes nothing and costs nothing, and the
// file holds the same bytes.
func TestLogProvePrintsOneForm(t *testing.T) {
	w := newWorkspace(t)
	for _, query := range [][]string{{"-index", "1"}, {"-from", "2"}} {
		args := append([]string{"log", "prove", "-db", w.path("log.sqlite")}, query...)
		plain, notes := w.run(0, append(args, "-out", w.path("proof"+query[0]))...)
		asJSON, sameNotes := w.run(0, append(args, "--json")...)
		if plain != asJSON || notes != sameNotes || plain != string(w.read("proof"+query[0]))+"\n" || !strings.HasPrefix(plain, "{") {
			t.Errorf("%v: %q, with --json %q; stderr %q and %q", query, plain, asJSON, notes, sameNotes)
		}
	}

	// The database allocates now and then, so the lowest of many runs counts.
	least := func(args ...string) float64 {
		var lowest float64
		for i := range 40 {
			n := testing.AllocsPerRun(1, func() {
				c := command{out: io.Discard, err: io.Discard}
				if code := c.run(t.Context(), args); code != 0 {
					t.Fatalf("%v: exit %d", args, code)
				}
			})
			if i == 0 || n < lowest {
				lowest = n
			}
		}
		return lowest
	}
	args := []string{"log", "prove", "-db", w.path("log.sqlite"), "-index", "1"}
	if plain, asJSON := least(args...), least(append(args, "--json")...); asJSON > plain+5 {
		t.Errorf("%v allocations with --json, %v without: the proof is encoded again", asJSON, plain)
	}
}
