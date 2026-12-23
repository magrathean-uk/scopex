package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// unrelatedLeaf makes a log grow, so that a consistency proof is not empty.
func unrelatedLeaf() tlog.Entry {
	return tlog.Entry{Type: tlog.OrgRegister, OrgID: "second-org", Domains: []string{"other.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum([]byte("unrelated fixture tenant"))}
}

func TestSignedRevocationStatusRenewsOldBundle(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	log := f.log.with(unrelatedLeaf())
	at := fixtureTime.Add(25 * time.Hour)
	for _, tc := range []struct {
		name   string
		change func(RevocationQuery, *RevocationStatus)
		want   Status
	}{
		{"signed status", func(RevocationQuery, *RevocationStatus) {}, Valid},
		{"unsigned absence", func(_ RevocationQuery, s *RevocationStatus) { s.NotRevoked = "" }, Unverifiable},
		{"absent checkpoint signature", func(_ RevocationQuery, s *RevocationStatus) {
			s.Checkpoint = "unsigned"
		}, Unverifiable},
		{"bad consistency path", func(_ RevocationQuery, s *RevocationStatus) {
			if len(s.Consistency.Hashes) == 0 {
				t.Fatal("fixture needs a consistency path")
			}
			s.Consistency.Hashes[0][0] ^= 1
		}, Unverifiable},
		{"signed for different subject", func(q RevocationQuery, s *RevocationStatus) {
			q.GrantDigest[0] ^= 1
			s.NotRevoked = signAbsence(t, s.Checkpoint, s.Consistency.To, q, true, q.SignerKeyIDs)
		}, Unverifiable},
		{"stale but correctly signed", func(q RevocationQuery, s *RevocationStatus) {
			var err error
			*s, err = log.status(t, at.Add(-DefaultMaxRevocationAge-time.Second))(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
		}, Unverifiable},
		{"revoking key without a revocation", func(_ RevocationQuery, s *RevocationStatus) {
			_, _, _, prove := log.tree(t, at)
			key := prove(1)
			s.RevokingKey = &key
		}, Unverifiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
				s, err := log.status(t, at)(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				tc.change(q, &s)
				wire, err := canon.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				return DecodeRevocationStatus(wire)
			})
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, at, policy, nil)
			if v.Status != tc.want || (tc.want == Unverifiable &&
				(!hasReason(v, RevocationUnverified) || !hasReason(v, CheckpointStale))) ||
				(tc.want == Valid && v.CheckpointAgeSeconds == nil) {
				t.Fatalf("unexpected online verdict: %+v", v)
			}
		})
	}
}

func TestSignedRevocationStatusCannotRollBack(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	answer := func(at time.Time) RevocationStatus {
		t.Helper()
		s, err := f.log.status(t, at)(t.Context(), f.query())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, tc := range []struct {
		name   string
		bundle bundle.Bundle
		status RevocationStatus
	}{
		{"older head", f.bundle, answer(fixtureTime.Add(-time.Second))},
		{"smaller tree", f.log.with(unrelatedLeaf()).build(t, f), answer(fixtureTime)},
	} {
		policy := f.policy
		policy.RevocationStatus = RevocationStatusFunc(func(context.Context, RevocationQuery) (RevocationStatus, error) {
			return tc.status, nil
		})
		v := Verify(t.Context(), tc.bundle, allowedTarget, fixtureTime, policy, nil)
		if v.Status != ValidWithWarnings || !hasReason(v, RevocationUnverified) {
			t.Errorf("%s: accepted an older checkpoint: %+v", tc.name, v)
		}
	}
}

// A revocation is permanent: neither the verifier's clock nor the age of the
// checkpoint that proves it may turn it into a weaker answer.
func TestProvedRevocationAlwaysCounts(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	revokedAt := fixtureTime.Add(2 * time.Minute)
	log := f.log.with(f.revocation(t, revokedAt))
	for _, tc := range []struct {
		name             string
		at, checkpointAt time.Time
		change           func(*RevocationStatus)
		incomplete       bool
	}{
		{"clock two minutes behind", fixtureTime, revokedAt, nil, false},
		{"stale checkpoint", revokedAt.Add(DefaultMaxRevocationAge + time.Second), revokedAt, nil, true},
		{"checkpoint too far ahead", fixtureTime, fixtureTime.Add(6 * time.Minute), nil, true},
		{"no consistency proof", revokedAt, revokedAt, func(s *RevocationStatus) { s.Consistency.Hashes = nil }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
				s, err := log.status(t, tc.checkpointAt)(ctx, q)
				if tc.change != nil {
					tc.change(&s)
				}
				return s, err
			})
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, tc.at, policy, nil)
			if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) != tc.incomplete ||
				hasReason(v, RevocationSignatureUnverified) {
				t.Fatalf("proved revocation was not applied: %+v", v)
			}
		})
	}
}

// An honest log has no revocation from before the grant or from after its own
// head. The leaf still says that the grant or the key is revoked.
func TestProvedRevocationWithOddTime(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	key := f.log.entries[1]
	key.Type, key.RevokedAt = tlog.KeyRevoke, fixtureTime.Add(time.Second)
	for _, tc := range []struct {
		name   string
		leaf   tlog.Entry
		status Status
		reason Reason
	}{
		{"grant, before its issue", f.revocation(t, f.bundle.Grant.IssuedAt.Add(-time.Second)), Revoked, GrantRevoked},
		{"grant, after the head", f.revocation(t, fixtureTime.Add(time.Second)), Revoked, GrantRevoked},
		{"key, after the head", key, ValidWithWarnings, KeyRevokedAfterIssuance},
	} {
		policy := f.policy
		policy.RevocationStatus = f.log.with(tc.leaf).status(t, fixtureTime)
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
		if v.Status != tc.status || !hasReason(v, tc.reason) || !hasReason(v, RevocationUnverified) {
			t.Errorf("%s: got %s %v", tc.name, v.Status, v.Reasons)
		}
	}
}

// "Wait" or "try another target" must not be the answer for a revoked grant,
// and an answer without a lookup has to say so.
func TestRevocationComesBeforeWindowAndTarget(t *testing.T) {
	hours := func(g *grant.Grant) {
		g.Constraints.Flags = append(g.Constraints.Flags, grant.BusinessHoursOnly)
		g.Constraints.BusinessHours = &grant.BusinessHours{Timezone: "UTC", Start: "12:00", End: "13:00"}
	}
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, true, hours)
	for _, tc := range []struct {
		name, target string
		at           time.Duration
		offline      Status
	}{
		{"before the window", allowedTarget, -2 * time.Minute, NotYetValid},
		{"after the window", allowedTarget, 7 * 24 * time.Hour, Expired},
		{"outside the daily hours", allowedTarget, 2 * time.Hour, NotYetValid},
		{"no target", "", 0, TargetNotInScope},
		{"excluded target", "excluded.example.test", 0, TargetNotInScope},
		{"unmatched target", "outside.test", 0, TargetNotInScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := fixtureTime.Add(tc.at)
			policy := f.policy
			if v := VerifyBytes(t.Context(), f.wire, tc.target, at, policy, nil); v.Status != Revoked || !hasReason(v, GrantRevoked) {
				t.Errorf("revoked grant: got %s %v", v.Status, v.Reasons)
			}
			policy.RevocationStatus = nil
			if v := VerifyBytes(t.Context(), f.wire, tc.target, at, policy, nil); v.Status != tc.offline || !hasReason(v, RevocationUnchecked) {
				t.Errorf("no revocation source: got %s %v, want %s", v.Status, v.Reasons, tc.offline)
			}
		})
	}
}

// Whoever holds the log key can log a revocation that nobody signed. It denies
// all the same, but the reader must learn that no signer stands behind it.
func TestRevocationSignature(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	genuine := f.revocation(t, fixtureTime)
	digest, err := tlog.RevocationDigest(genuine.OrgID, genuine.GrantDigest, genuine.RevokedAt)
	if err != nil {
		t.Fatal(err)
	}
	with := func(change func(*sig.Envelope)) tlog.Entry {
		leaf, envelope := genuine, *genuine.RevocationSignature
		change(&envelope)
		leaf.RevocationSignature = &envelope
		return leaf
	}
	passkeySigner := newPasskey(t)
	passkeyLeaf := f.log.entries[1]
	passkeyLeaf.KeyID, passkeyLeaf.Alg, passkeyLeaf.PublicKey = "passkey-1", sig.WebAuthn, passkeySigner.public
	byPasskey := with(func(e *sig.Envelope) {
		*e = passkeySigner.sign(t, sig.PurposeRevocation, digest, userPresent)
		e.KeyID = "passkey-1"
	})
	foreignKey := f.log.entries[1]
	foreignKey.OrgID = "second-org"
	webAuthn := sig.WebAuthnPolicy{RPID: passkeyRPID, Origins: []string{passkeyOrigin}}
	replaceKey := func(index int) func(*RevocationStatus, func(int) bundle.EntryProof) {
		return func(s *RevocationStatus, prove func(int) bundle.EntryProof) {
			key := prove(index)
			s.RevokingKey = &key
		}
	}

	for _, tc := range []struct {
		name   string
		log    madeLog
		policy sig.WebAuthnPolicy
		change func(*RevocationStatus, func(int) bundle.EntryProof)
		signed bool
	}{
		{name: "signed by the signer", log: f.log.with(genuine), signed: true},
		{name: "signed before version 2", log: f.log.with(with(func(e *sig.Envelope) {
			e.Signature = ed25519.Sign(f.signer, digest[:])
		})), signed: true},
		{name: "signed by a passkey", log: f.log.with(passkeyLeaf, byPasskey), policy: webAuthn, signed: true},
		{name: "passkey without a passkey policy", log: f.log.with(passkeyLeaf, byPasskey)},
		{name: "invented signature", log: f.log.with(with(func(e *sig.Envelope) {
			e.Signature = bytes.Repeat([]byte{1}, ed25519.SignatureSize)
		}))},
		{name: "signature on the grant", log: f.log.with(with(func(e *sig.Envelope) {
			*e = f.bundle.Signatures[0]
		}))},
		{name: "no revoking key", log: f.log.with(genuine), change: func(s *RevocationStatus, _ func(int) bundle.EntryProof) {
			s.RevokingKey = nil
		}},
		{name: "another leaf", log: f.log.with(genuine), change: replaceKey(2)},
		{name: "unproved key leaf", log: f.log.with(genuine), change: func(s *RevocationStatus, _ func(int) bundle.EntryProof) {
			s.RevokingKey.Proof.Index++
		}},
		{name: "key of another organisation", log: f.log.with(foreignKey, genuine), change: replaceKey(3)},
		{name: "key added after the revocation", log: f.log.with(byPasskey, passkeyLeaf), policy: webAuthn},
		{name: "key with another ID", log: f.log.with(passkeyLeaf, genuine), policy: webAuthn, change: replaceKey(3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.WebAuthn = tc.policy
			policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
				s, err := tc.log.status(t, fixtureTime)(ctx, q)
				if err == nil && tc.change != nil {
					_, _, _, prove := tc.log.tree(t, fixtureTime)
					tc.change(&s, prove)
				}
				return s, err
			})
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
			if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) ||
				hasReason(v, RevocationSignatureUnverified) == tc.signed {
				t.Fatalf("got %s %v, want revoked with a verified signature: %t", v.Status, v.Reasons, tc.signed)
			}
		})
	}
}

func TestSignedRevocationStatusChecksInclusion(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, true)
	policy := f.policy
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) {
		t.Fatalf("proved grant revocation was not applied: %+v", v)
	}
	policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
		s, err := f.log.status(t, fixtureTime)(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		s.Revocations[0].Proof.Index--
		return s, nil
	})
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
	if v.Status != ValidWithWarnings || !hasReason(v, RevocationUnverified) || hasReason(v, GrantRevoked) {
		t.Fatalf("unproved grant revocation was treated as authentic: %+v", v)
	}
}

func TestSignedRevocationStatusChecksKeyTiming(t *testing.T) {
	for _, offset := range []time.Duration{-time.Second, 0, time.Second} {
		f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
		key := f.log.entries[1]
		key.Type, key.RevokedAt = tlog.KeyRevoke, f.bundle.Grant.IssuedAt.Add(offset)
		f.policy.RevocationStatus = f.log.with(key).status(t, fixtureTime)
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
		want, why := Invalid, KeyRevokedAtIssuance
		if offset > 0 {
			want, why = ValidWithWarnings, KeyRevokedAfterIssuance
		}
		if v.Status != want || !hasReason(v, why) || hasReason(v, RevocationUnverified) {
			t.Errorf("key revoked at offset %s: %+v", offset, v)
		}
	}
}

func TestRevocationStatusStrictDecoding(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	q := f.query()
	s, err := f.policy.RevocationStatus.LookupRevocations(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := canon.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRevocationStatus(wire); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{`"extra":true,"v":2`, `"v":2,"v":2`, `"v":1`} {
		if _, err := DecodeRevocationStatus(bytes.Replace(wire, []byte(`"v":2`), []byte(mutation), 1)); err == nil {
			t.Errorf("accepted a non-schema status member: %s", mutation)
		}
	}
	q.SignerKeyIDs = []string{"sort-b", "sort-a"}
	wire, err = canon.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRevocationQuery(wire); err == nil {
		t.Fatal("accepted a noncanonical query key order")
	}
}
