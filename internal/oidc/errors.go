package oidc

import (
	"errors"
	"fmt"
)

// ErrIdentity matches every sign-in failure of this package. Use errors.As with
// *Error to learn the cause.
var ErrIdentity = errors.New("identity provider could not authenticate an organisation account")

// Kind says who has to act on a failed sign-in.
type Kind string

const (
	// Unavailable: the provider did not answer, or not usefully. Try again.
	Unavailable Kind = "unavailable"
	// ClientRejected: the provider refused this server's registration, for
	// example an expired client secret. The operator has to act.
	ClientRejected Kind = "client_rejected"
	// TokenInvalid: the authorisation code or the ID token failed a check.
	TokenInvalid Kind = "token_invalid"
	// AccountNotEligible: a genuine account that is not a member account of an
	// organisation with a verified domain.
	AccountNotEligible Kind = "account_not_eligible"
)

// Error is safe to log: Step is a fixed word for the check or request that
// failed, and Status the provider's HTTP status, or 0 without an answer. It
// never holds a token, a code or a claim.
type Error struct {
	Kind   Kind
	Step   string
	Status int
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("sign-in failed: %s at %s (provider status %d)", e.Kind, e.Step, e.Status)
	}
	return fmt.Sprintf("sign-in failed: %s at %s", e.Kind, e.Step)
}

func (e *Error) Is(target error) bool { return target == ErrIdentity }

func tokenInvalid(step string) error { return &Error{Kind: TokenInvalid, Step: step} }

func notEligible(step string) error { return &Error{Kind: AccountNotEligible, Step: step} }

func unavailable(step string, status int) error {
	return &Error{Kind: Unavailable, Step: step, Status: status}
}

// lookupFailed keeps the cause that a lookup reported, and otherwise treats the
// failure as an outage of that lookup.
func lookupFailed(err error, step string) error {
	var known *Error
	if errors.As(err, &known) {
		return known
	}
	return unavailable(step, 0)
}
