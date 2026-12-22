package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// memoryLog accepts leaves in any order, as a dishonest operator could write
// them. The store refuses most of these logs.
type memoryLog struct {
	leaves [][]byte
	hashes []tlog.Hash
}

func (l *memoryLog) LeafCount() (int64, error)        { return int64(len(l.leaves)), nil }
func (l *memoryLog) Leaf(index int64) ([]byte, error) { return l.leaves[index], nil }

func (l *memoryLog) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indices))
	for i, index := range indices {
		out[i] = l.hashes[index]
	}
	return out, nil
}

func (l *memoryLog) AppendLeaf(_ int64, leaf []byte, hashes []tlog.Hash) error {
	l.leaves = append(l.leaves, leaf)
	l.hashes = append(l.hashes, hashes...)
	return nil
}

// madeLog lists the leaves of a log and the positions that the bundle proves.
// A zero revoke means that the bundle carries no key revocation.
type madeLog struct {
	entries                 []tlog.Entry
	org, key, issue, revoke int
	at                      time.Time
}

func honestLog(f fixture) madeLog {
	return madeLog{
		entries: []tlog.Entry{f.bundle.Organisation.Entry, f.bundle.Keys[0].Enrolment.Entry, f.bundle.Issue.Entry},
		org:     0, key: 1, issue: 2, at: fixtureTime,
	}
}

// build returns the fixture bundle with genuine proofs from the made log, and
// a function that proves any other leaf under the same checkpoint.
func (l madeLog) build(t *testing.T, f fixture) (bundle.Bundle, func(int) bundle.EntryProof) {
	t.Helper()
	log := &memoryLog{}
	for _, entry := range l.entries {
		if _, err := tlog.Append(log, entry); err != nil {
			t.Fatal(err)
		}
	}
	head, signed, err := tlog.NewCheckpoint(log, fixtureOrigin, f.logKey, l.at)
	if err != nil {
		t.Fatal(err)
	}
	prove := func(index int) bundle.EntryProof {
		t.Helper()
		proof, err := tlog.ProveInclusion(log, head.Size, int64(index))
		if err != nil {
			t.Fatal(err)
		}
		return bundle.EntryProof{Entry: l.entries[index], Proof: proof}
	}
	b := f.bundle
	b.Organisation, b.Issue, b.Checkpoint = prove(l.org), prove(l.issue), string(signed)
	b.Keys = []bundle.KeyProof{{Enrolment: prove(l.key)}}
	if l.revoke != 0 {
		revocation := prove(l.revoke)
		b.Keys[0].Revocation = &revocation
	}
	return b, prove
}

type refuseIdentity struct{}

func (refuseIdentity) VerifyIdentity(context.Context, tlog.Entry, []byte) error {
	return errors.New("evidence refused")
}

func TestLogAndPolicyChecks(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	issuedAt := f.bundle.Grant.IssuedAt
	untilEnd := f.bundle.Grant.NotAfter.Sub(fixtureTime)
	revoked := func(l *madeLog) tlog.Entry {
		entry := l.entries[1]
		entry.Type, entry.RevokedAt = tlog.KeyRevoke, issuedAt.Add(time.Minute)
		return entry
	}
	for _, tc := range []struct {
		name   string
		log    func(*madeLog)
		change func(*bundle.Bundle, *Policy)
		at     time.Duration
		status Status
		reason Reason
	}{
		{name: "unchanged", status: Valid},

		{name: "organisation proof hash", change: func(b *bundle.Bundle, _ *Policy) {
			b.Organisation.Proof.Hashes[0][0] ^= 1
		}, status: Invalid, reason: LogProofInvalid},
		{name: "issue proof hash", change: func(b *bundle.Bundle, _ *Policy) {
			b.Issue.Proof.Hashes[0][0] ^= 1
		}, status: Invalid, reason: LogProofInvalid},
		{name: "issue proof index", change: func(b *bundle.Bundle, _ *Policy) {
			b.Issue.Proof.Index++
		}, status: Invalid, reason: LogProofInvalid},
		{name: "key proof hash", change: func(b *bundle.Bundle, _ *Policy) {
			b.Keys[0].Enrolment.Proof.Hashes[0][0] ^= 1
		}, status: Invalid, reason: LogProofInvalid},
		{name: "unlogged key level", change: func(b *bundle.Bundle, _ *Policy) {
			b.Keys[0].Enrolment.Entry.Assurance = tlog.SignerDomainControl
		}, status: Invalid, reason: LogProofInvalid},
		{name: "key revocation proof hash", log: func(l *madeLog) {
			l.entries, l.revoke = append(l.entries, revoked(l)), 3
		}, change: func(b *bundle.Bundle, _ *Policy) {
			b.Keys[0].Revocation.Proof.Hashes[0][0] ^= 1
		}, status: Invalid, reason: LogProofInvalid},

		{name: "another organisation's registration", log: func(l *madeLog) {
			l.entries[0].OrgID = "second-org"
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "unregistered domain", log: func(l *madeLog) {
			l.entries[0].Domains = []string{"other.test"}
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "another organisation's issue leaf", log: func(l *madeLog) {
			l.entries[2].OrgID = "second-org"
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "another grant's issue leaf", log: func(l *madeLog) {
			l.entries[2].GrantDigest = canon.Sum([]byte("another grant"))
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "wrong issue time", log: func(l *madeLog) {
			l.entries[2].IssuedAt = issuedAt.Add(time.Second)
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "different signer list", log: func(l *madeLog) {
			l.entries[2].SignerKeyIDs = []string{"signer-1", "signer-2"}
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "checkpoint before issuance", log: func(l *madeLog) {
			l.at = issuedAt.Add(-time.Second)
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "organisation registered after issuance", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[2], l.entries[0], l.entries[1]}
			l.issue, l.org, l.key = 0, 1, 2
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "another organisation's key", log: func(l *madeLog) {
			l.entries[1].OrgID = "second-org"
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key logged before its organisation", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[1], l.entries[0], l.entries[2]}
			l.key, l.org = 0, 1
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key logged after issuance", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[0], l.entries[2], l.entries[1]}
			l.issue, l.key = 1, 2
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key supplied twice", change: func(b *bundle.Bundle, _ *Policy) {
			b.Keys = append(b.Keys, b.Keys[0])
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "revocation of another key", log: func(l *madeLog) {
			other := revoked(l)
			other.KeyID = "signer-2"
			l.entries, l.revoke = append(l.entries, other), 3
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key revoked before enrolment", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[0], revoked(l), l.entries[1], l.entries[2]}
			l.revoke, l.key, l.issue = 1, 2, 3
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key revocation dated after the checkpoint", log: func(l *madeLog) {
			late := revoked(l)
			late.RevokedAt = fixtureTime.Add(time.Second)
			l.entries, l.revoke = append(l.entries, late), 3
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key revocation logged before issuance", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[0], l.entries[1], revoked(l), l.entries[2]}
			l.revoke, l.issue = 2, 3
		}, status: Invalid, reason: KeyRevokedAtIssuance},

		{name: "key added at issuance", log: func(l *madeLog) {
			l.entries[1].AddedAt = issuedAt
		}, status: Valid},
		{name: "key added after issuance", log: func(l *madeLog) {
			l.entries[1].AddedAt = issuedAt.Add(time.Nanosecond)
		}, status: Invalid, reason: KeyNotYetEnrolled},

		{name: "checkpoint five minutes ahead", log: func(l *madeLog) {
			l.at = fixtureTime.Add(5 * time.Minute)
		}, status: Valid},
		{name: "checkpoint six minutes ahead", log: func(l *madeLog) {
			l.at = fixtureTime.Add(6 * time.Minute)
		}, status: Unverifiable, reason: CheckpointFromFuture},

		{name: "no log key", change: func(_ *bundle.Bundle, p *Policy) {
			p.LogVerifierKey = ""
		}, status: Unverifiable, reason: LogTrustMissing},
		{name: "no log origin", change: func(_ *bundle.Bundle, p *Policy) {
			p.LogOrigin = ""
		}, status: Unverifiable, reason: LogTrustMissing},
		{name: "negative signer minimum", change: func(_ *bundle.Bundle, p *Policy) {
			p.MinimumSigners = -1
		}, status: Unverifiable, reason: PolicyInvalid},
		{name: "evidence differs from the logged commitment", change: func(b *bundle.Bundle, _ *Policy) {
			b.IdentityEvidence = []byte("other evidence")
		}, status: Invalid, reason: IdentityEvidenceInvalid},
		{name: "evidence refused by the caller", change: func(_ *bundle.Bundle, p *Policy) {
			p.Identity = refuseIdentity{}
		}, status: Unverifiable, reason: IdentityEvidenceInvalid},

		{name: "just before the window", at: -time.Minute - time.Nanosecond, status: NotYetValid, reason: WindowNotStarted},
		{name: "first instant of the window", at: -time.Minute, status: Valid},
		{name: "last instant of the window", log: func(l *madeLog) {
			l.at = f.bundle.Grant.NotAfter
		}, at: untilEnd - time.Nanosecond, status: Valid},
		{name: "end of the window", log: func(l *madeLog) {
			l.at = f.bundle.Grant.NotAfter
		}, at: untilEnd, status: Expired, reason: WindowEnded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, policy := honestLog(f), f.policy
			if tc.log != nil {
				tc.log(&log)
			}
			b, _ := log.build(t, f)
			if tc.change != nil {
				tc.change(&b, &policy)
			}
			v := Verify(t.Context(), b, allowedTarget, fixtureTime.Add(tc.at), policy, nil)
			// The reason that settles a verdict is always the last one.
			if v.Status != tc.status || (tc.reason != "" && v.Reasons[len(v.Reasons)-1] != tc.reason) {
				t.Fatalf("got %s %v, want %s %s", v.Status, v.Reasons, tc.status, tc.reason)
			}
			unbound := slices.Contains([]Reason{LogProofInvalid, LogBindingInvalid, KeyNotYetEnrolled, LogTrustMissing}, tc.reason)
			if unbound && (v.Untrusted != nil || v.Activities != nil || v.Constraints != nil || v.IdentityBasis != "") {
				t.Fatalf("verdict on an unauthenticated grant carries grant fields: %+v", v)
			}
		})
	}
}

func TestDailyHoursInVerdict(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Constraints.Flags = append(g.Constraints.Flags, grant.BusinessHoursOnly)
		g.Constraints.BusinessHours = &grant.BusinessHours{Timezone: "UTC", Start: "12:00", End: "13:00"}
	})
	for _, tc := range []struct {
		at     time.Duration
		status Status
	}{{-time.Second, NotYetValid}, {0, Valid}, {time.Hour - time.Second, Valid}, {time.Hour, NotYetValid}} {
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime.Add(tc.at), f.policy, nil)
		if v.Status != tc.status || hasReason(v, OutsideBusinessHours) != (tc.status == NotYetValid) {
			t.Errorf("offset %s: got %s %v, want %s", tc.at, v.Status, v.Reasons, tc.status)
		}
	}
}

// An authentic grant that misses only the caller's policy must not look like
// an unauthenticated one.
func TestPolicyRefusalKeepsAuthenticatedFields(t *testing.T) {
	member := makeFixture(t, tlog.IDPMember, noKeyRevocation)
	retired := makeFixture(t, tlog.IDPAdmin, 0)
	for _, tc := range []struct {
		f      fixture
		change func(*Policy)
		reason Reason
	}{
		{member, func(p *Policy) { p.MinimumSigners = 2 }, SignerCountInsufficient},
		{member, func(p *Policy) { p.RequireStrongSigners = true }, SignerAssuranceInsufficient},
		{retired, func(*Policy) {}, KeyRevokedAtIssuance},
	} {
		policy := tc.f.policy
		tc.change(&policy)
		v := VerifyBytes(t.Context(), tc.f.wire, allowedTarget, fixtureTime, policy, nil)
		if v.Status != Invalid || !hasReason(v, tc.reason) {
			t.Fatalf("got %s %v, want %s", v.Status, v.Reasons, tc.reason)
		}
		if len(v.Activities) == 0 || v.Constraints == nil || v.Untrusted == nil || v.IdentityBasis != IdentityOperatorAttested {
			t.Errorf("%s: verdict lacks authenticated fields: %+v", tc.reason, v)
		}
	}
}

func TestPasskeyGrantNeedsPolicy(t *testing.T) {
	const rpID, origin = "example.test", "https://example.test"
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	log := honestLog(f)
	log.entries[1].Alg = sig.WebAuthn
	// A COSE_Key map for Ed25519: key type 1, algorithm -8, curve 6 and the point.
	log.entries[1].PublicKey = append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, private[32:]...)
	b, _ := log.build(t, f)

	digest := b.Issue.Entry.GrantDigest
	client := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(digest[:]) +
		`","origin":"` + origin + `"}`)
	rpHash, clientHash := canon.Sum([]byte(rpID)), canon.Sum(client)
	authenticator := append(rpHash[:], 0x01, 0, 0, 0, 1) // User present, counter 1.
	b.Signatures = []sig.Envelope{{KeyID: "signer-1", Alg: sig.WebAuthn, AuthenticatorData: authenticator, ClientDataJSON: client,
		Signature: ed25519.Sign(private, append(bytes.Clone(authenticator), clientHash[:]...))}}

	for _, tc := range []struct {
		name   string
		policy sig.WebAuthnPolicy
		status Status
		reason Reason
	}{
		{"configured", sig.WebAuthnPolicy{RPID: rpID, Origins: []string{origin}}, Valid, ""},
		{"no RP ID", sig.WebAuthnPolicy{Origins: []string{origin}}, Unverifiable, PolicyInvalid},
		{"no origins", sig.WebAuthnPolicy{RPID: rpID}, Unverifiable, PolicyInvalid},
		{"other origin", sig.WebAuthnPolicy{RPID: rpID, Origins: []string{"https://other.test"}}, Invalid, SignatureInvalid},
	} {
		policy := f.policy
		policy.WebAuthn = tc.policy
		v := Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
		if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) {
			t.Errorf("%s: got %s %v, want %s %s", tc.name, v.Status, v.Reasons, tc.status, tc.reason)
		}
	}
}

// Logging a revoked grant a second time needs no signer, so it must not hide
// the revocation that stands between the two issue leaves.
func TestReissuedGrantStaysRevoked(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	log := honestLog(f)
	log.entries = append(log.entries, grantRevocation(t, f, fixtureTime.Add(-10*time.Minute)), log.entries[2])
	log.issue = 4
	b, prove := log.build(t, f)
	size := int64(len(log.entries))
	policy := f.policy
	policy.RevocationStatus = RevocationStatusFunc(func(_ context.Context, q RevocationQuery) (RevocationStatus, error) {
		text, err := absenceNote(b.Checkpoint, size, q, false, q.SignerKeyIDs)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := note.NewSigner(f.logKey)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := note.Sign(&note.Note{Text: text}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return RevocationStatus{V: RevocationStatusVersion, Checkpoint: b.Checkpoint,
			Consistency: tlog.ConsistencyProof{From: size, To: size},
			Revocations: []bundle.EntryProof{prove(3)}, NotRevoked: string(signed)}, nil
	})
	v := Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) {
		t.Fatalf("second issue leaf hid the revocation: %+v", v)
	}
}
