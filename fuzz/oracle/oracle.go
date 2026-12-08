// Package oracle holds the checks shared by the scopex fuzz harnesses.
//
// The forgery oracle: universe/ holds a handful of bundles that were really
// signed (by throwaway keys) and logged (by a throwaway log key). The harness
// pins the matching log key, like a verifier would. If any input, however
// mutated, gets past the signature, log and binding checks, the grant it
// carries must be byte-identical to one of those signed grants, and its signer
// list must be that grant's signer list. Anything else is a signature bypass.
package oracle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"embed"
	"fmt"
	"slices"
	"sync"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/fuzz/fixture"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/verify"
)

//go:embed universe/*.json
var universeFS embed.FS

const LogOrigin = fixture.LogOrigin

// FixtureTime is the verification time of every harness: inside the window of every universe grant.
var FixtureTime = fixture.Time

// Targets are the concrete targets a verification is run for once an input authenticates.
var Targets = []string{
	"https://ok.example.test/api",
	"https://app.example.test/api/v1",
	"https://app.example.test/api/admin/x",
	"excluded.example.test",
	"192.0.2.5",
	"2001:db8::1",
	"example.test",
	"203.0.113.9",
}

type known struct {
	canonical []byte
	signers   []string
	statuses  map[string]verify.Status
}

var (
	once     sync.Once
	policy   verify.Policy
	universe map[canon.Digest]known
)

func load() {
	logKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	public, err := note.NewEd25519VerifierKey(LogOrigin, logKey.Public().(ed25519.PublicKey))
	if err != nil {
		panic(err)
	}
	policy = verify.Policy{LogOrigin: LogOrigin, LogVerifierKey: public}
	universe = map[canon.Digest]known{}
	entries, err := universeFS.ReadDir("universe")
	if err != nil || len(entries) == 0 {
		panic("fuzz/oracle/universe is empty: run go run ./fuzz/gen")
	}
	for _, e := range entries {
		wire, err := universeFS.ReadFile("universe/" + e.Name())
		if err != nil {
			panic(err)
		}
		b, err := bundle.Decode(wire)
		if err != nil {
			panic(fmt.Sprintf("universe %s does not decode (stale: run go run ./fuzz/gen): %v", e.Name(), err))
		}
		canonical, err := b.Grant.Canonical()
		if err != nil {
			panic(err)
		}
		k := known{canonical: canonical, statuses: map[string]verify.Status{}}
		for i, target := range Targets {
			v := verify.Verify(context.Background(), b, target, FixtureTime, policy, nil)
			if v.Untrusted == nil {
				panic(fmt.Sprintf("universe %s does not authenticate: %s %v", e.Name(), v.Status, v.Reasons))
			}
			if i == 0 {
				for _, s := range v.Signers {
					k.signers = append(k.signers, s.KeyID)
				}
			}
			k.statuses[target] = v.Status
		}
		universe[canon.Sum(canonical)] = k
	}
}

// Check runs one fuzz input through decoding and verification and applies the
// forgery oracle. It returns a description of the first violation, or nil.
func Check(wire []byte) error {
	once.Do(load)
	ctx := context.Background()
	v := verify.VerifyBytes(ctx, wire, Targets[0], FixtureTime, policy, nil)
	if v.V != verify.VerdictVersion || v.Status == "" {
		return fmt.Errorf("verification returned an incomplete verdict: %+v", v)
	}
	if _, err := canon.Marshal(v); err != nil {
		return fmt.Errorf("verdict does not marshal: %w", err)
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		if v.Status != verify.Invalid {
			return fmt.Errorf("undecodable input got status %s", v.Status)
		}
		return nil
	}
	// Decoding is canonical: re-encoding decodes again to the same bytes.
	again, err := b.Canonical()
	if err != nil {
		return fmt.Errorf("decoded bundle does not re-encode: %w", err)
	}
	b2, err := bundle.Decode(again)
	if err != nil {
		return fmt.Errorf("canonical re-encoding does not decode: %w", err)
	}
	if again2, err := b2.Canonical(); err != nil || !bytes.Equal(again, again2) {
		return fmt.Errorf("canonical encoding is not a fixed point (%v)", err)
	}
	if v.Untrusted == nil {
		return nil // did not authenticate: signatures, log proofs and bindings were not all accepted
	}

	// The input authenticated. Everything signed must be exactly what was signed.
	canonical, err := b.Grant.Canonical()
	if err != nil {
		return fmt.Errorf("authenticated grant is not canonical: %w", err)
	}
	k, ok := universe[canon.Sum(canonical)]
	if !ok {
		return fmt.Errorf("FORGERY: authenticated a grant that was never signed (status %s, %d bytes of grant)", v.Status, len(canonical))
	}
	if !bytes.Equal(k.canonical, canonical) {
		return fmt.Errorf("FORGERY: authenticated grant has the digest of a signed grant but different bytes")
	}
	var signers []string
	for _, s := range v.Signers {
		signers = append(signers, s.KeyID)
	}
	if !slices.Equal(signers, k.signers) {
		return fmt.Errorf("FORGERY: signer set %v differs from the signed grant's %v", signers, k.signers)
	}
	if v.Untrusted.TesterName != b.Grant.Tester.Name || v.Untrusted.Contact != b.Grant.Contact || v.Untrusted.Notes != b.Grant.Notes {
		return fmt.Errorf("verdict text differs from the signed grant")
	}
	// The verdict for each concrete target may not be better than the pristine bundle's.
	for _, target := range Targets {
		got := verify.Verify(ctx, b, target, FixtureTime, policy, nil)
		if authorising(got.Status) && !authorising(k.statuses[target]) {
			return fmt.Errorf("FORGERY: target %q is %s, the signed bundle gives %s", target, got.Status, k.statuses[target])
		}
	}
	return nil
}

func authorising(s verify.Status) bool { return s == verify.Valid || s == verify.ValidWithWarnings }
