package verify

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type refuseIdentity struct{}

func (refuseIdentity) VerifyIdentity(context.Context, tlog.Entry, []byte) error {
	return errors.New("evidence refused")
}

func TestLogAndPolicyChecks(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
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
			l.issue, l.org, l.keys = 0, 1, []int{2}
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "another organisation's key", log: func(l *madeLog) {
			l.entries[1].OrgID = "second-org"
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key logged before its organisation", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[1], l.entries[0], l.entries[2]}
			l.keys, l.org = []int{0}, 1
		}, status: Invalid, reason: LogBindingInvalid},
		{name: "key logged after issuance", log: func(l *madeLog) {
			l.entries = []tlog.Entry{l.entries[0], l.entries[2], l.entries[1]}
			l.issue, l.keys = 1, []int{2}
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
			l.revoke, l.keys, l.issue = 1, []int{2}, 3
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
			log, policy := f.log.with(), f.policy
			if tc.log != nil {
				tc.log(&log)
			}
			b := log.build(t, f)
			policy.RevocationStatus = log.status(t, log.at)
			if tc.change != nil {
				tc.change(&b, &policy)
			}
			v := Verify(t.Context(), b, allowedTarget, fixtureTime.Add(tc.at), policy, nil)
			// The reason that settles a verdict is always the last one.
			if v.Status != tc.status || (tc.reason != "" && v.Reasons[len(v.Reasons)-1] != tc.reason) {
				t.Fatalf("got %s %v, want %s %s", v.Status, v.Reasons, tc.status, tc.reason)
			}
			if v.Untrusted != nil && tc.reason == KeyRevokedAtIssuance && !hasReason(v, RevocationUnchecked) {
				t.Fatalf("verdict does not say that revocation was not looked up: %v", v.Reasons)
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
		at := fixtureTime.Add(tc.at)
		f.policy.RevocationStatus = f.log.status(t, slices.MaxFunc([]time.Time{fixtureTime, at}, time.Time.Compare))
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, at, f.policy, nil)
		if v.Status != tc.status || hasReason(v, OutsideBusinessHours) != (tc.status == NotYetValid) {
			t.Errorf("offset %s: got %s %v, want %s", tc.at, v.Status, v.Reasons, tc.status)
		}
	}
}

// A build with an older time zone list must say so instead of calling a signed
// grant malformed or the moment forbidden.
func TestUnknownTimezoneIsUnverifiable(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Constraints.Flags = append(g.Constraints.Flags, grant.BusinessHoursOnly)
		g.Constraints.BusinessHours = &grant.BusinessHours{Timezone: "Atlantis/Capital", Start: "00:00", End: "23:59"}
	})
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != Unverifiable || !hasReason(v, TimezoneUnknown) {
		t.Fatalf("got %+v", v)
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
		if len(v.Activities) == 0 || v.Constraints == nil || v.Untrusted == nil || v.IdentityBasis != IdentityOperatorAttested ||
			!hasReason(v, RevocationUnchecked) {
			t.Errorf("%s: verdict lacks authenticated fields: %+v", tc.reason, v)
		}
	}
}

// Logging a revoked grant a second time needs no signer, so it must not hide
// the revocation that stands between the two issue leaves.
func TestReissuedGrantStaysRevoked(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	log := f.log.with(f.revocation(t, fixtureTime.Add(-10*time.Minute)), f.log.entries[2])
	log.issue = 4
	b := log.build(t, f)
	policy := f.policy
	policy.RevocationStatus = log.status(t, fixtureTime)
	v := Verify(t.Context(), b, allowedTarget, fixtureTime, policy, nil)
	if v.Status != Revoked || !hasReason(v, GrantRevoked) || hasReason(v, RevocationUnverified) {
		t.Fatalf("second issue leaf hid the revocation: %+v", v)
	}
}
