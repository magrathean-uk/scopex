package server

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/magrathean-uk/scopex/internal/oidc"
)

// signInFailure says why a sign-in did not complete, for the operator's log.
// It never holds a token, a code, a claim or a domain.
type signInFailure struct {
	provider, kind, step string
	upstream             int
	status               int    // of the answer, 401 when 0
	code                 string // of the answer, login_failed when empty
}

func identityFailure(provider string, err error) signInFailure {
	f := signInFailure{provider: provider, kind: "unknown"}
	var cause *oidc.Error
	if !errors.As(err, &cause) {
		return f
	}
	f.step, f.upstream = cause.Step, cause.Status
	switch cause.Kind {
	case oidc.Unavailable:
		f.kind, f.status, f.code = "provider_unavailable", http.StatusServiceUnavailable, "provider_unavailable"
	case oidc.ClientRejected:
		f.kind, f.status, f.code = "client_rejected", http.StatusBadGateway, "provider_rejected_client"
	case oidc.TokenInvalid:
		f.kind = "token_invalid"
	case oidc.AccountNotEligible:
		f.kind, f.code = "account_not_eligible", "account_not_eligible"
	}
	return f
}

// authorizationFailure reads the error with which a provider answers instead of
// a code. The browser carries it, so only known values reach the log.
func authorizationFailure(provider, value string) signInFailure {
	f := signInFailure{provider: provider, kind: "authorization_refused", step: "other"}
	switch value {
	case "access_denied", "login_required", "consent_required", "interaction_required", "account_selection_required":
		f.step = value
	case "server_error", "temporarily_unavailable":
		f.step, f.status, f.code = value, http.StatusServiceUnavailable, "provider_unavailable"
	case "invalid_request", "invalid_scope", "unauthorized_client", "unsupported_response_type", "invalid_client":
		f.step, f.status, f.code = value, http.StatusBadGateway, "provider_rejected_client"
	}
	return f
}

func (s *Server) refuseSignIn(w http.ResponseWriter, r *http.Request, f signInFailure) {
	if f.status == 0 {
		f.status = http.StatusUnauthorized
	}
	if f.code == "" {
		f.code = "login_failed"
	}
	attrs := []any{"request_id", requestID(r.Context()), "provider", f.provider, "kind", f.kind, "step", f.step}
	if f.upstream != 0 {
		attrs = append(attrs, "upstream_status", f.upstream)
	}
	s.logger.Warn("sign-in failed", attrs...)
	s.signInProblem(w, r, f.status, f.code)
}

// signInFailed answers a callback whose identity was accepted.
func (s *Server) signInFailed(w http.ResponseWriter, r *http.Request, provider string, err error) {
	f := signInFailure{provider: provider, kind: "refused", status: http.StatusForbidden}
	var refused refusal
	switch {
	case errors.As(err, &refused):
		f.step, f.status, f.code = refused.code, refused.status, refused.code
	case errors.Is(err, errInitialDomain):
		f.step, f.code = "initial_domain", "company_domain_required"
	case errors.Is(err, errForbidden):
		f.step, f.code = "domain_held", "forbidden"
	default:
		keepCause(w, err)
		s.signInProblem(w, r, http.StatusInternalServerError, "internal_error")
		return
	}
	s.refuseSignIn(w, r, f)
}

var signInAdvice = map[string]string{
	"login_failed":             "Sign-in did not complete. Start again from the sign-in page and finish within ten minutes in the same browser.",
	"provider_unavailable":     "The sign-in provider cannot be reached at the moment. Try again in a few minutes.",
	"provider_rejected_client": "The sign-in provider refused this Scopex server. The operator has to correct the provider settings.",
	"account_not_eligible":     "This account cannot be used here. Sign in with a work account whose domain your organisation has verified with the provider.",
	"account_blocked":          "An administrator of your organisation has blocked this account. Ask them to lift the block.",
	"company_domain_required":  "Your organisation is still on its initial provider domain. Verify a domain of your own with the provider, then sign in again.",
	"forbidden":                "Your domain is registered here for another organisation or sign-in provider. Try the provider your colleagues use, or ask the operator.",
	"rate_limited":             "Too many requests. Wait a minute, then try again.",
	"internal_error":           "The server hit an internal error. Try again shortly.",
}

// signInProblem answers a browser with a page, because the provider sends the
// person here directly, and any other client with the usual JSON.
func (s *Server) signInProblem(w http.ResponseWriter, r *http.Request, status int, code string) {
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		problem(w, r, status, code)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Scopex sign-in failed</title>
</head>
<body>
  <main>
    <h1>Sign-in failed</h1>
    <p>%s</p>
    <p><a href="/login">Back to the sign-in page</a></p>
    <p>Error: %s. Request: %s.</p>
  </main>
</body>
</html>
`, html.EscapeString(signInAdvice[code]), html.EscapeString(code), html.EscapeString(requestID(r.Context())))
}
