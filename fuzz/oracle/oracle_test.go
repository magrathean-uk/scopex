package oracle

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func genuine(t *testing.T, name string) (bundle.Bundle, verify.Verdict) {
	t.Helper()
	once.Do(load)
	wire, err := universeFS.ReadFile("universe/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(wire); err != nil {
		t.Fatalf("pristine universe bundle is rejected: %v", err)
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	return b, Verdict(wire)
}

// The oracle must be live: a bundle that verifies but whose grant is not in the signed
// universe has to be reported as a forgery. Remove one signed grant and feed its bundle.
func TestForgeryIsDetected(t *testing.T) {
	b, _ := genuine(t, "cloud-app")
	wire, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := b.GrantDigest()
	if err != nil {
		t.Fatal(err)
	}
	saved := universe[digest]
	delete(universe, digest)
	defer func() { universe[digest] = saved }()
	if err := Check(wire); err == nil || !strings.Contains(err.Error(), "FORGERY") {
		t.Fatalf("an authenticated grant outside the universe was not flagged: %v", err)
	}
}

// Each case is what a verifier would let through that had lost one single check: the grant is genuine, and one
// thing beside it is not.
func TestAlteredEvidenceIsDetected(t *testing.T) {
	flip := func(raw []byte) []byte {
		raw = slices.Clone(raw)
		raw[len(raw)-1] ^= 1
		return raw
	}
	for _, tc := range []struct {
		name, bundle string
		change       func(*bundle.Bundle, *verify.Verdict)
		want         string // empty: the change is harmless
	}{
		{"signature", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Signatures[0].Signature = flip(b.Signatures[0].Signature)
		}, "another signature"},
		{"passkey signature", "passkey", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Signatures[0].Signature = flip(b.Signatures[0].Signature)
		}, "another signature"},
		{"sign count of a passkey", "passkey", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Signatures[0].AuthenticatorData = flip(b.Signatures[0].AuthenticatorData)
		}, "another signature"},
		{"one signer twice", "two-signers", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Signatures[1] = b.Signatures[0]
		}, "another signature"},
		{"one signer missing", "two-signers", func(b *bundle.Bundle, v *verify.Verdict) {
			b.Signatures, b.Keys, v.Signers = b.Signatures[:1], b.Keys[:1], v.Signers[:1]
		}, "number of signatures or keys"},
		{"level of a member key", "member-revoked-after", func(b *bundle.Bundle, v *verify.Verdict) {
			b.Keys[0].Enrolment.Entry.Assurance = tlog.IDPAdmin
			b.Keys[0].Revocation.Entry.Assurance = tlog.IDPAdmin
			v.Signers[0].Level = tlog.IDPAdmin
		}, "another key enrolment"},
		{"proof of a key", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Keys[0].Enrolment.Proof.Index = 0
		}, "another key enrolment"},
		{"time of a key revocation", "member-revoked-after", func(b *bundle.Bundle, v *verify.Verdict) {
			later := b.Keys[0].Revocation.Entry.RevokedAt.Add(time.Minute)
			b.Keys[0].Revocation.Entry.RevokedAt, v.Signers[0].RevokedAt = later, later
		}, "another key revocation"},
		{"key revocation that was never logged", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Keys[0].Revocation = &b.Issue
		}, "another key revocation"},
		{"level of the organisation", "golden", func(b *bundle.Bundle, v *verify.Verdict) {
			b.Organisation.Entry.Method, b.Organisation.Entry.Level = tlog.ESeal, tlog.Qualified
			v.Organisation = tlog.Qualified
		}, "another organisation entry"},
		{"issue entry", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Issue.Entry.SignerKeyIDs = []string{"signer-2"}
		}, "another issue entry"},
		{"identity evidence", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.IdentityEvidence = []byte("another tenant")
		}, "another identity evidence"},
		{"time of the checkpoint", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Checkpoint = strings.Replace(b.Checkpoint, "T12:00:00Z", "T12:01:00Z", 1)
		}, "another checkpoint"},
		{"checkpoint signed by another key", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Checkpoint = strings.Replace(b.Checkpoint, "— "+LogOrigin, "— other.example.test", 1)
		}, "another checkpoint"},
		{"level in the verdict", "member-revoked-after", func(_ *bundle.Bundle, v *verify.Verdict) {
			v.Signers[0].Level = tlog.IDPAdmin
		}, "signer assurance"},
		{"revocation missing in the verdict", "member-revoked-after", func(_ *bundle.Bundle, v *verify.Verdict) {
			v.Signers[0].RevokedAt = time.Time{}
		}, "signer assurance"},
		{"identity basis in the verdict", "golden", func(_ *bundle.Bundle, v *verify.Verdict) {
			v.IdentityBasis = verify.IdentityDNSVerified
		}, "claims an identity"},
		{"notes in the verdict", "golden", func(_ *bundle.Bundle, v *verify.Verdict) {
			v.Untrusted.Notes = "edited"
		}, "verdict text"},

		{"key revocation left out", "member-revoked-after", func(b *bundle.Bundle, v *verify.Verdict) {
			b.Keys[0].Revocation, v.Signers[0].RevokedAt = nil, time.Time{}
		}, ""},
		{"another order of signatures and keys", "two-signers", func(b *bundle.Bundle, _ *verify.Verdict) {
			slices.Reverse(b.Signatures)
			slices.Reverse(b.Keys)
		}, ""},
		{"unsigned evidence left out", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Extras, b.IdentityEvidence = tlog.Extras{}, nil
		}, ""},
		{"checkpoint line of a witness", "golden", func(b *bundle.Bundle, _ *verify.Verdict) {
			b.Checkpoint += "— witness.example.test AAAAAAAA\n"
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, v := genuine(t, tc.bundle)
			tc.change(&b, &v)
			_, err := authentic(b, v)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("harmless change was flagged: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// A genuine bundle is still refused outside its window or hours, and under a policy that names no passkey site.
func TestGenuineBundleIsRefused(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name, bundle string
		at           time.Duration
		change       func(*verify.Policy)
		status       verify.Status
		reason       verify.Reason
	}{
		{"before the window", "golden", -2 * time.Minute, nil, verify.NotYetValid, verify.WindowNotStarted},
		{"at the end of the window", "golden", 7 * day, nil, verify.Expired, verify.WindowEnded},
		{"before the hours", "urls-hours", 21*time.Hour - time.Second, nil, verify.NotYetValid, verify.OutsideBusinessHours},
		{"after the hours", "urls-hours", 5*time.Hour + 30*time.Minute, nil, verify.NotYetValid, verify.OutsideBusinessHours},
		{"no passkey policy", "passkey", 0, func(p *verify.Policy) { p.WebAuthn = sig.WebAuthnPolicy{} }, verify.Unverifiable, verify.PolicyInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := genuine(t, tc.bundle)
			policy := policy
			if tc.change != nil {
				tc.change(&policy)
			}
			v := verify.Verify(t.Context(), b, Targets[0], FixtureTime.Add(tc.at), policy, nil)
			if v.Status != tc.status || !slices.Contains(v.Reasons, tc.reason) {
				t.Errorf("got %s %v, want %s with %s", v.Status, v.Reasons, tc.status, tc.reason)
			}
		})
	}
}

// Checks that a genuine bundle whose expected status is lower than the verifier's answer is reported.
func TestWiderScopeIsDetected(t *testing.T) {
	b, _ := genuine(t, "golden")
	wire, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := b.Grant.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	digest := canon.Sum(canonical)
	saved := universe[digest]
	narrower := saved
	narrower.statuses[0] = verify.TargetNotInScope
	universe[digest] = narrower
	defer func() { universe[digest] = saved }()
	if err := Check(wire); err == nil || !strings.Contains(err.Error(), "FORGERY: target") {
		t.Fatalf("a target outside the expected scope was not flagged: %v", err)
	}
}

// The second reading of the scope rules has to object to a query that the matcher should not have authorised.
func TestScopeViolationIsDetected(t *testing.T) {
	for _, tc := range []struct {
		target, exclusion, query, want string
	}{
		{"*.example.test", "excluded.example.test", "https://excluded.example.test/x", "covers it"},
		{"*.example.test", "excluded.example.test", "a.b.example.test", "does not cover it"},
		{"*.example.test", "excluded.example.test", "example.test", "does not cover it"},
		{"*.example.test", "excluded.example.test", "ok.example.test", ""},
		{"example.test", "*.example.test", "example.test", ""},
		{"app.example.test", "https://app.example.test/admin", "app.example.test", "covers it"},
		{"app.example.test", "https://app.example.test/admin", "https://app.example.test:443/ADMIN/x", "covers it"},
		{"app.example.test", "https://app.example.test/admin", "https://app.example.test/a/../admin", "covers it"},
		{"app.example.test", "https://app.example.test/admin", "https://app.example.test/administrator", ""},
		{"app.example.test", "https://app.example.test/", "https://app.example.test/x", "covers it"},
		{"https://app.example.test/api", "192.0.2.7", "https://app.example.test/API", "does not cover it"},
		{"https://app.example.test/api", "192.0.2.7", "https://app.example.test/apis", "does not cover it"},
		{"https://app.example.test/api", "192.0.2.7", "http://app.example.test/api", "does not cover it"},
		{"https://app.example.test/api", "192.0.2.7", "https://app.example.test:8443/api", "does not cover it"},
		{"https://app.example.test/api", "192.0.2.7", "app.example.test", "does not cover it"},
		{"https://app.example.test/api", "192.0.2.7", "https://app.example.test/api/v1", ""},
		{"http://192.0.2.7:8080/", "192.0.2.8", "http://[::ffff:192.0.2.7]:8080/x", ""},
		{"192.0.2.0/24", "192.0.2.128/25", "::ffff:192.0.2.200", "covers it"},
		{"192.0.2.0/24", "192.0.2.128/25", "192.0.3.1", "does not cover it"},
		{"192.0.2.0/24", "192.0.2.128/25", "https://192.0.2.5/", ""},
		{"cloud-account:aws:1", "cloud-account:aws:2", "cloud-account:aws:2", "covers it"},
		{"cloud-account:aws:1", "cloud-account:aws:2", "app:aws:1", "does not cover it"},
		{"app:ios:test.app", "app:ios:test.other", "app:iOS:test.app", ""},
	} {
		t.Run(tc.target+" "+tc.query, func(t *testing.T) {
			target, err := grant.ParseSelector(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			exclusion, err := grant.ParseSelector(tc.exclusion)
			if err != nil {
				t.Fatal(err)
			}
			err = scopeViolation(target, exclusion, tc.query)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}
