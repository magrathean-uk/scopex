package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func addUnrelatedLogLeaf(t *testing.T, f fixture) {
	t.Helper()
	if err := f.db.Update(t.Context(), func(w store.Writer) error {
		evidence := []byte("unrelated fixture tenant")
		_, err := w.RegisterOrg(tlog.Entry{Type: tlog.OrgRegister, OrgID: "second-org", Domains: []string{"other.test"},
			Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(evidence)}, evidence)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSignedRevocationStatusRenewsOldBundle(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	addUnrelatedLogLeaf(t, f) // Require a non-empty consistency proof.
	at := fixtureTime.Add(25 * time.Hour)
	live := StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey, Now: func() time.Time { return at }}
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
			text, err := absenceNote(s.Checkpoint, s.Consistency.To, q, true, q.SignerKeyIDs)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := note.NewSigner(f.logKey)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := note.Sign(&note.Note{Text: text}, signer)
			if err != nil {
				t.Fatal(err)
			}
			s.NotRevoked = string(wire)
		}, Unverifiable},
		{"stale but correctly signed", func(q RevocationQuery, s *RevocationStatus) {
			stale := live
			stale.Now = func() time.Time { return at.Add(-DefaultMaxRevocationAge - time.Second) }
			var err error
			*s, err = stale.LookupRevocations(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
		}, Unverifiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := f.policy
			policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
				s, err := live.LookupRevocations(ctx, q)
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
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	live := StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey, Now: func() time.Time { return fixtureTime }}
	oldBundle := f.bundle
	oldCheckpoint, err := tlog.ReadCheckpoint([]byte(oldBundle.Checkpoint))
	if err != nil {
		t.Fatal(err)
	}
	q := RevocationQuery{V: RevocationStatusVersion, OrgID: oldBundle.Grant.OrgID,
		GrantDigest: oldBundle.Issue.Entry.GrantDigest, SignerKeyIDs: oldBundle.Issue.Entry.SignerKeyIDs, From: oldCheckpoint.Size}
	olderTime := live
	olderTime.Now = func() time.Time { return fixtureTime.Add(-time.Second) }
	oldTimeStatus, err := olderTime.LookupRevocations(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	oldSizeStatus, err := live.LookupRevocations(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	addUnrelatedLogLeaf(t, f)
	var newerBundle bundle.Bundle
	if err := f.db.View(t.Context(), func(view store.Reader) error {
		head, signed, err := tlog.NewCheckpoint(view, fixtureOrigin, f.logKey, fixtureTime)
		if err != nil {
			return err
		}
		newerBundle, err = bundle.FromSnapshot(view, f.bundle.Grant.GrantID, store.Checkpoint{Head: head, Signed: signed})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		bundle bundle.Bundle
		status RevocationStatus
	}{{oldBundle, oldTimeStatus}, {newerBundle, oldSizeStatus}} {
		policy := f.policy
		policy.RevocationStatus = RevocationStatusFunc(func(context.Context, RevocationQuery) (RevocationStatus, error) {
			return tc.status, nil
		})
		v := Verify(t.Context(), tc.bundle, allowedTarget, fixtureTime, policy, nil)
		if v.Status != ValidWithWarnings || !hasReason(v, RevocationUnverified) {
			t.Errorf("accepted an older checkpoint: %+v", v)
		}
	}
}

// grantRevocation signs a revocation of the fixture grant with its signer key.
func grantRevocation(t *testing.T, f fixture, at time.Time) tlog.Entry {
	t.Helper()
	issue := f.bundle.Issue.Entry
	digest, err := tlog.RevocationDigest(issue.OrgID, issue.GrantDigest, at)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign("signer-1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)), digest)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Entry{Type: tlog.GrantRevoke, OrgID: issue.OrgID, GrantDigest: issue.GrantDigest, RevokedAt: at,
		RevocationSignature: &signature}
}

// A revocation is permanent: neither the verifier's clock nor the age of the
// checkpoint that proves it may turn it into a weaker answer.
func TestProvedRevocationAlwaysCounts(t *testing.T) {
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	revokedAt := fixtureTime.Add(2 * time.Minute)
	if err := f.db.Update(t.Context(), func(w store.Writer) error {
		_, err := w.RevokeGrant(grantRevocation(t, f, revokedAt), sig.WebAuthnPolicy{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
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
			live := StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey,
				Now: func() time.Time { return tc.checkpointAt }}
			policy := f.policy
			policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
				s, err := live.LookupRevocations(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				if tc.change != nil {
					tc.change(&s)
				}
				return s, nil
			})
			v := VerifyBytes(t.Context(), f.wire, allowedTarget, tc.at, policy, nil)
			if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) != tc.incomplete {
				t.Fatalf("proved revocation was not applied: %+v", v)
			}
		})
	}
}

func TestSignedRevocationStatusChecksInclusion(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	live := StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey, Now: func() time.Time { return fixtureTime }}
	policy := f.policy
	policy.RevocationStatus = live
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) {
		t.Fatalf("proved grant revocation was not applied: %+v", v)
	}
	policy.RevocationStatus = RevocationStatusFunc(func(ctx context.Context, q RevocationQuery) (RevocationStatus, error) {
		s, err := live.LookupRevocations(ctx, q)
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
		f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
		key := f.bundle.Keys[0].Enrolment.Entry
		key.Type, key.RevokedAt = tlog.KeyRevoke, f.bundle.Grant.IssuedAt.Add(offset)
		if err := f.db.Update(t.Context(), func(w store.Writer) error { _, err := w.RevokeKey(key); return err }); err != nil {
			t.Fatal(err)
		}
		f.policy.RevocationStatus = StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey,
			Now: func() time.Time { return fixtureTime }}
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
	f := makeFixtureWithRevocations(t, tlog.IDPAdmin, noKeyRevocation, false)
	q := RevocationQuery{V: RevocationStatusVersion, OrgID: f.bundle.Grant.OrgID,
		GrantDigest: f.bundle.Issue.Entry.GrantDigest, SignerKeyIDs: f.bundle.Issue.Entry.SignerKeyIDs, From: 3}
	live := StoreRevocations{Store: f.db, LogOrigin: fixtureOrigin, LogSignerKey: f.logKey, Now: func() time.Time { return fixtureTime }}
	s, err := live.LookupRevocations(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := canon.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range [][]byte{[]byte(`"extra":true,"v":1`), []byte(`"v":1,"v":1`)} {
		if _, err := DecodeRevocationStatus(bytes.Replace(wire, []byte(`"v":1`), mutation, 1)); err == nil {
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
