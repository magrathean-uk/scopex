package verify

import (
	"slices"
	"testing"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func TestActivityAuthorisation(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) {
		g.Activities = []grant.Activity{grant.Recon, grant.DoS}
	})
	for _, tc := range []struct {
		activity grant.Activity
		status   Status
		reason   Reason
	}{
		{"", Valid, ActivityUnchecked},
		{grant.Recon, Valid, ""},
		{grant.Exploit, ActivityNotAuthorised, ActivityNotListed},
		{grant.DoS, ActivityNotAuthorised, ActivityForbidden},
		{"rm-rf", ActivityNotAuthorised, ActivityInvalid},
	} {
		policy := f.policy
		policy.Activity = tc.activity
		v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, policy, nil)
		if v.Status != tc.status || (tc.reason != "" && !hasReason(v, tc.reason)) ||
			(tc.reason != ActivityInvalid && v.Activity != tc.activity) {
			t.Errorf("activity %q: got %s %v, want %s %s", tc.activity, v.Status, v.Reasons, tc.status, tc.reason)
		}
		if hasReason(v, ActivityUnchecked) != (tc.activity == "") {
			t.Errorf("activity %q: reasons %v misreport whether it was checked", tc.activity, v.Reasons)
		}
		if !slices.Equal(v.Activities, []grant.Activity{grant.Recon, grant.DoS}) || v.Constraints == nil ||
			!slices.Equal(v.Constraints.Flags, []grant.ConstraintFlag{grant.NoDoS}) {
			t.Errorf("activity %q: verdict lacks the grant's activities or constraints: %+v", tc.activity, v)
		}
	}
}

func TestRequireTesterGivesTesterUnbound(t *testing.T) {
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation)
	f.policy.RequireTester = true
	v := VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != TesterNotBound || v.TesterBound || !hasReason(v, TesterProofRequired) {
		t.Fatalf("unbound tester under RequireTester: %+v", v)
	}
	// Warnings collected earlier must not survive as a valid-with-warnings status.
	f.policy.RequireIndependentIdentity = true
	v = VerifyBytes(t.Context(), f.wire, allowedTarget, fixtureTime, f.policy, nil)
	if v.Status != TesterNotBound {
		t.Fatalf("warned and unbound tester: %+v", v)
	}
}
