// Package oracle holds the checks shared by the scopex fuzz harnesses.
//
// The forgery oracle: universe/ holds a handful of bundles that were really
// signed (by throwaway keys) and logged (by a throwaway log key). The harness
// pins the matching log key, like a verifier would. If any input, however
// mutated, gets past the signature, log and binding checks, the grant it
// carries must be byte-identical to one of those signed grants, and so must
// every signature, log entry and proof beside it. Signatures and the log each
// guard the grant, so comparing the grant alone would not show that one of the
// two is broken. Anything else is a bypass.
package oracle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"embed"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/fuzz/fixture"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

//go:embed universe/*.json
var universeFS embed.FS

const LogOrigin = fixture.LogOrigin

// FixtureTime is the verification time of every harness: inside the window of every universe grant.
var FixtureTime = fixture.Time

// Targets are the concrete targets a verification is run for once an input authenticates.
var Targets = [...]string{
	"https://ok.example.test/api",
	"https://app.example.test/api/v1",
	"https://app.example.test/api/admin/x",
	"app.example.test",
	"excluded.example.test",
	"example.test",
	"192.0.2.5",
	"203.0.113.9",
	"2001:db8::1",
	"cloud-account:aws:123456789012",
	"app:ios:test.example.app",
}

const (
	yes  = verify.ValidWithWarnings // never plain valid, because no harness asks about a revocation
	no   = verify.TargetNotInScope
	part = verify.TargetPartiallyExcluded
)

// expected holds the status of every universe bundle for each of Targets, in that order. It is written by
// hand from the scope of each grant in gen, never taken from the verifier, which it checks.
var expected = map[string][len(Targets)]verify.Status{
	"golden.json":               {yes, yes, yes, yes, no, no, yes, no, no, no, no},
	"member-revoked-after.json": {yes, yes, yes, yes, no, no, yes, no, no, no, no},
	"two-signers.json":          {yes, yes, yes, yes, no, no, yes, no, no, no, no},
	"domain-control.json":       {yes, yes, yes, yes, no, no, yes, no, no, no, no},
	"urls-hours.json":           {no, yes, no, no, no, no, no, no, yes, no, no},
	"cloud-app.json":            {no, no, no, no, no, yes, no, no, no, yes, yes},
	"passkey.json":              {yes, yes, no, part, no, no, yes, no, no, no, no},
}

type known struct {
	bundle    bundle.Bundle
	canonical []byte
	statuses  [len(Targets)]verify.Status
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
	policy = verify.Policy{LogOrigin: LogOrigin, LogVerifierKey: public, WebAuthn: fixture.WebAuthn}
	universe = map[canon.Digest]known{}
	entries, err := universeFS.ReadDir("universe")
	if err != nil || len(entries) != len(expected) {
		panic(fmt.Sprintf("fuzz/oracle/universe has %d bundles, want %d (stale: run (cd fuzz && go run ./gen ..)): %v", len(entries), len(expected), err))
	}
	for _, e := range entries {
		wire, err := universeFS.ReadFile("universe/" + e.Name())
		if err != nil {
			panic(err)
		}
		b, err := bundle.Decode(wire)
		if err != nil {
			panic(fmt.Sprintf("universe %s does not decode (stale: run (cd fuzz && go run ./gen ..)): %v", e.Name(), err))
		}
		canonical, err := b.Grant.Canonical()
		if err != nil {
			panic(err)
		}
		statuses, ok := expected[e.Name()]
		if !ok {
			panic(fmt.Sprintf("universe %s has no expected statuses: add them to the table in fuzz/oracle/oracle.go", e.Name()))
		}
		for i, target := range Targets {
			v := verify.Verify(context.Background(), b, target, FixtureTime, policy, nil)
			if v.Untrusted == nil {
				panic(fmt.Sprintf("universe %s does not authenticate: %s %v", e.Name(), v.Status, v.Reasons))
			}
			if v.Status != statuses[i] {
				panic(fmt.Sprintf("universe %s for target %s: got %s %v, want %s", e.Name(), target, v.Status, v.Reasons, statuses[i]))
			}
		}
		if os.Getenv("SCOPEX_FUZZ_SELFTEST") == "forge:"+e.Name() {
			continue // self-test: pretend this signed bundle was never signed, so it reads as a forgery
		}
		universe[canon.Sum(canonical)] = known{bundle: b, canonical: canonical, statuses: statuses}
	}
}

// Verdict verifies one input for the first target under the policy of the harnesses.
func Verdict(wire []byte) verify.Verdict {
	once.Do(load)
	return verify.VerifyBytes(context.Background(), wire, Targets[0], FixtureTime, policy, nil)
}

// Check runs one fuzz input through decoding and verification and applies the
// forgery oracle. It returns a description of the first violation, or nil.
func Check(wire []byte) error {
	once.Do(load)
	ctx := context.Background()
	// VerifyBytes is Decode followed by Verify, and answers schema_invalid for anything Decode
	// refuses; decoding once here keeps each input to one (costly) decode.
	b, err := bundle.Decode(wire)
	if err != nil {
		return nil
	}
	v := verify.Verify(ctx, b, Targets[0], FixtureTime, policy, nil)
	if v.V != verify.VerdictVersion || v.Status == "" {
		return fmt.Errorf("verification returned an incomplete verdict: %+v", v)
	}
	if _, err := canon.Marshal(v); err != nil {
		return fmt.Errorf("verdict does not marshal: %w", err)
	}
	if v.Untrusted == nil {
		return nil // did not authenticate: signatures, log proofs and bindings were not all accepted
	}
	k, err := authentic(b, v)
	if err != nil {
		return err
	}
	for i, target := range Targets {
		got := v.Status // v is the verdict for the first target
		if i > 0 {
			got = verify.Verify(ctx, b, target, FixtureTime, policy, nil).Status
		}
		if got == k.statuses[i] {
			continue
		}
		if authorising(got) {
			return fmt.Errorf("FORGERY: target %q is %s, want %s", target, got, k.statuses[i])
		}
		return fmt.Errorf("target %q of a signed grant is %s, want %s", target, got, k.statuses[i])
	}
	return nil
}

// authentic checks an input that the verifier authenticated with the verdict v.
// The input must carry exactly what was signed and logged, and the verdict must
// say no more than that. It returns the signed original.
func authentic(b bundle.Bundle, v verify.Verdict) (known, error) {
	canonical, err := b.Grant.Canonical()
	if err != nil {
		return known{}, fmt.Errorf("authenticated grant is not canonical: %w", err)
	}
	k, ok := universe[canon.Sum(canonical)]
	if !ok {
		return known{}, fmt.Errorf("FORGERY: authenticated a grant that was never signed (status %s, %d bytes of grant)", v.Status, len(canonical))
	}
	if !bytes.Equal(k.canonical, canonical) {
		return known{}, fmt.Errorf("FORGERY: authenticated grant has the digest of a signed grant but different bytes")
	}
	if err := sameEvidence(b, k.bundle); err != nil {
		return known{}, err
	}

	// The evidence is genuine from here on, so it says what the verdict may claim.
	var signers []verify.SignerAssurance
	for _, key := range b.Keys {
		signer := verify.SignerAssurance{KeyID: key.Enrolment.Entry.KeyID, Level: key.Enrolment.Entry.Assurance}
		if signer.Level == tlog.SignerDomainControl {
			signer.Level = tlog.IDPMember // nobody looked it up in DNS, so it is only a claim of the log's operator
		}
		if key.Revocation != nil {
			signer.RevokedAt = key.Revocation.Entry.RevokedAt
		}
		signers = append(signers, signer)
	}
	slices.SortFunc(signers, func(a, b verify.SignerAssurance) int { return strings.Compare(a.KeyID, b.KeyID) })
	if !same(v.Signers, signers) {
		return known{}, fmt.Errorf("FORGERY: signer assurance %+v differs from the logged %+v", v.Signers, signers)
	}
	if v.Organisation != b.Organisation.Entry.Level || v.IdentityBasis != verify.IdentityOperatorAttested ||
		v.IdentityEvidenceVerified || v.TesterBound {
		return known{}, fmt.Errorf("FORGERY: verdict claims an identity that nobody proved: %+v", v)
	}
	if v.Untrusted == nil || v.Untrusted.TesterName != b.Grant.Tester.Name || v.Untrusted.Contact != b.Grant.Contact ||
		v.Untrusted.Notes != b.Grant.Notes {
		return known{}, fmt.Errorf("verdict text differs from the signed grant")
	}
	return k, nil
}

// sameEvidence compares everything that authenticates the grant with the signed
// original. Three things may differ, because nothing signs them: the order of
// signatures and keys, the material for witnesses, timestamps and identity that
// a holder can add or leave out, and a key revocation that is left out. The
// last one changes the warnings of the verdict, never its status.
func sameEvidence(got, want bundle.Bundle) error {
	differs := func(what string) error { return fmt.Errorf("FORGERY: authenticated with another %s", what) }
	if !sameCheckpoint(got.Checkpoint, want.Checkpoint) {
		return differs("checkpoint")
	}
	if !same(got.Organisation, want.Organisation) {
		return differs("organisation entry or proof")
	}
	if !same(got.Issue, want.Issue) {
		return differs("issue entry or proof")
	}
	if len(got.IdentityEvidence) != 0 && !bytes.Equal(got.IdentityEvidence, want.IdentityEvidence) {
		return differs("identity evidence")
	}
	signatures := make(map[string]sig.Envelope)
	for _, envelope := range want.Signatures {
		signatures[envelope.KeyID] = envelope
	}
	keys := make(map[string]bundle.KeyProof)
	for _, key := range want.Keys {
		keys[key.Enrolment.Entry.KeyID] = key
	}
	if len(got.Signatures) != len(signatures) || len(got.Keys) != len(keys) {
		return differs("number of signatures or keys")
	}
	for _, envelope := range got.Signatures {
		if !same(envelope, signatures[envelope.KeyID]) {
			return differs("signature")
		}
		delete(signatures, envelope.KeyID) // each counts once
	}
	for _, key := range got.Keys {
		id := key.Enrolment.Entry.KeyID
		original := keys[id]
		if !same(key.Enrolment, original.Enrolment) {
			return differs("key enrolment or proof")
		}
		if key.Revocation != nil && !same(key.Revocation, original.Revocation) {
			return differs("key revocation or proof")
		}
		delete(keys, id)
	}
	return nil
}

// sameCheckpoint requires the signed text and the log's own signature line. Lines of other keys may be added.
func sameCheckpoint(got, want string) bool {
	text, line, _ := strings.Cut(want, "\n\n")
	gotText, lines, _ := strings.Cut(got, "\n\n")
	return gotText == text && strings.Contains("\n"+lines, "\n"+line)
}

// same compares two values by their wire form.
func same(a, b any) bool {
	left, err := canon.Marshal(a)
	if err != nil {
		return false
	}
	right, err := canon.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}

func authorising(s verify.Status) bool { return s == verify.Valid || s == verify.ValidWithWarnings }
