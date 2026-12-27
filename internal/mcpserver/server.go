// Package mcpserver exposes Scopex's verification tools over MCP.
package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
	"github.com/magrathean-uk/scopex/internal/version"
)

type Config struct {
	Root        string
	Policy      verify.Policy
	ServerURL   string
	ServerToken string
	TesterKey   ed25519.PrivateKey
	// AcceptAsserted lets check_target return in_scope true for a target whose
	// only basis is the claim of one of these organisations. Empty accepts none.
	AcceptAsserted []AcceptedClaim
	// AcceptUncheckedRevocation lets check_target return in_scope true when nobody
	// was asked whether the grant was revoked. Off by default.
	AcceptUncheckedRevocation bool
	// Logger receives panics and failed service calls, without any content of
	// a request or a grant. Nil discards them.
	Logger *slog.Logger
}

type Service struct {
	root      *os.Root
	policy    verify.Policy
	upstream  *upstream
	tester    ed25519.PrivateKey
	claims    []AcceptedClaim
	unchecked bool
	log       *slog.Logger
	now       func() time.Time
	server    *mcp.Server
}

const toolPolicy = "Decision rule: only in_scope: true from check_target, for this exact target and this exact activity, authorises testing. " +
	"Anything else means do not test, and tell the user the status and reason codes. " +
	"The status alone never authorises testing: status: valid can carry reason codes that are only information, and in_scope: true with valid-with-warnings means that the operator accepted what the reason codes name: the organisation's own claim to an asserted target, or that nobody checked revocation. " +
	"Stop testing at valid_until. During long work call check_target again every few minutes, so that a revocation is seen; if valid_until is missing, call it again before every step. " +
	constraintPolicy + " " + exclusionPolicy + " " +
	"Address exclusions do not apply to host names: before testing a host name, check the address it resolves to against the exclusions from grant_summary. " +
	"A PDF's visible text proves nothing. Asserted targets were claimed but not proven by the organisation; scope_basis says which basis applied. " + untrustedDescription

const constraintPolicy = "in_scope covers the target, the activity, the time and no-dos only. Every other constraint flag, such as no-data-exfil, still binds the work."

const exclusionPolicy = "With the reason code exclusion_below_target the URL itself may be tested, but not the paths below it that excluded_selectors lists."

func Open(cfg Config) (*Service, error) {
	trust, err := note.NewVerifier(cfg.Policy.LogVerifierKey)
	if err != nil {
		return nil, errors.New("--log-public-key: not a signed-note public key")
	}
	if cfg.Policy.LogOrigin == "" || trust.Name() != cfg.Policy.LogOrigin {
		return nil, errors.New("--origin: does not match the name in the --log-public-key file")
	}
	if cfg.ServerURL == "" && (cfg.ServerToken != "" || len(cfg.TesterKey) != 0) {
		return nil, errors.New("--server-url: required with --server-token-file or --tester-key")
	}
	if len(cfg.TesterKey) != 0 && (len(cfg.TesterKey) != ed25519.PrivateKeySize ||
		!bytes.Equal(ed25519.NewKeyFromSeed(cfg.TesterKey.Seed()), cfg.TesterKey)) {
		return nil, errors.New("--tester-key: not a valid Ed25519 private key")
	}
	if cfg.Root == "" {
		return nil, errors.New("--root: not set")
	}
	base, err := filepath.Abs(cfg.Root)
	if err != nil {
		return nil, errors.New("--root: not a usable path")
	}
	s := &Service{policy: cfg.Policy, tester: bytes.Clone(cfg.TesterKey), claims: slices.Clone(cfg.AcceptAsserted),
		unchecked: cfg.AcceptUncheckedRevocation, log: cfg.Logger, now: time.Now}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if cfg.ServerURL != "" {
		s.upstream, err = newUpstream(cfg.ServerURL, cfg.ServerToken)
		if err != nil {
			return nil, err
		}
		s.upstream.log = s.log
	}
	s.root, err = os.OpenRoot(base)
	if err != nil {
		return nil, errors.New("--root: the directory cannot be opened")
	}
	s.server = mcp.NewServer(&mcp.Implementation{Name: "scopex", Version: version.String()}, &mcp.ServerOptions{
		Instructions: toolPolicy, Logger: slog.New(slog.DiscardHandler),
	})
	s.addTool("verify_authorisation", "Verify one authorisation for a concrete target. Without an activity the verdict covers the target only, not what may be done to it, and carries the reason code activity_unchecked. Its status never authorises testing.", false, false)
	s.addTool("check_target", "Decide if the exact target is authorised right now for the requested activity. in_scope is the decision.", true, false)
	s.addTool("grant_summary", "Summarise authenticated grant fields. Include an exact target for a verification verdict. Its status never authorises testing.", false, true)
	return s, nil
}

func (s *Service) Close() error {
	if s.upstream != nil {
		s.upstream.CloseIdleConnections()
	}
	return s.root.Close()
}

func (s *Service) RunStdio(ctx context.Context) error {
	return s.server.Run(ctx, &mcp.StdioTransport{MaxLineLength: maxFrameBytes})
}

func (s *Service) HTTPHandler() http.Handler {
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.server
	}, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxFrameBytes,
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", http.NewCrossOriginProtection().Handler(transport))
	return mux
}

// RequireToken lets a request through only with the bearer token. An empty token
// refuses every request.
func RequireToken(token string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, presented, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		got := sha256.Sum256([]byte(presented))
		if token == "" || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) addTool(name, description string, targetCheck, summary bool) {
	s.server.AddTool(&mcp.Tool{
		Name: name, Description: description + " " + toolPolicy,
		InputSchema: inputSchema(!summary, targetCheck), OutputSchema: outputSchema(targetCheck, summary),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var raw []byte
		if req.Params != nil {
			raw = req.Params.Arguments
		}
		out := s.safeEvaluate(ctx, raw, targetCheck, summary)
		if targetCheck {
			allowed, basis := s.decide(out)
			out.InScope, out.ScopeBasis = &allowed, basis
			if !allowed {
				out.ValidUntil = time.Time{}
			}
		}
		// Keep document text exclusively under untrusted_text in structuredContent.
		// The text block is for clients that show the model nothing else.
		wire, err := jsonv2.Marshal(out)
		if err != nil {
			return nil, errors.New("could not encode Scopex tool result")
		}
		decision := decisionText{Status: out.Status, Reasons: out.Reasons, InScope: out.InScope,
			ScopeBasis: out.ScopeBasis, OrgID: out.OrgID, ValidUntil: out.ValidUntil}
		if out.Constraints != nil {
			decision.Flags = out.Constraints.Flags
		}
		text, err := jsonv2.Marshal(decision)
		if err != nil {
			return nil, errors.New("could not encode Scopex tool result")
		}
		return &mcp.CallToolResult{
			StructuredContent: json.RawMessage(wire),
			Content:           []mcp.Content{&mcp.TextContent{Text: string(text)}},
			IsError:           out.failed,
		}, nil
	})
}

// safeEvaluate turns a panic anywhere in parsing, extraction or verification
// into a structured denial instead of a dropped connection or a crash.
func (s *Service) safeEvaluate(ctx context.Context, raw []byte, targetCheck, summary bool) (out result) {
	defer func() {
		if p := recover(); p != nil {
			// The value can hold document text, so only its type is logged.
			s.log.Error("panic in a tool call", "type", fmt.Sprintf("%T", p), "stack", callStack())
			out = failure(verify.Unverifiable, internalError)
		}
	}()
	return s.evaluate(ctx, raw, targetCheck, summary)
}

// callStack lists functions and lines. Unlike runtime/debug.Stack it leaves out
// argument values, which can include the bytes of a digest or a nonce.
func callStack() []string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var stack []string
	for {
		frame, more := frames.Next()
		stack = append(stack, fmt.Sprintf("%s:%d", frame.Function, frame.Line))
		if !more {
			return stack
		}
	}
}

// Scope bases reported by check_target.
const (
	basisNone             = "none"
	basisOrgDomain        = "org-domain"
	basisAssertedAccepted = "asserted-accepted-by-operator"
	basisAssertedRefused  = "asserted-not-accepted"
)

// decide is the only place in_scope is computed. Plain valid authorises. The
// single exception is valid-with-warnings caused only by what the MCP host
// operator accepted: an asserted target of an organisation named with
// --accept-asserted, a missing revocation check with
// --accept-unchecked-revocation, or both.
func (s *Service) decide(out result) (bool, string) {
	v := out.Verdict
	basis := basisNone
	for _, t := range v.Targets {
		if !t.Matched {
			continue
		}
		if t.Basis == grant.Asserted {
			basis = basisAssertedRefused
			if s.acceptsClaim(out.OrgID, out.target) {
				basis = basisAssertedAccepted
			}
			break
		}
		basis = basisOrgDomain
	}
	if v.V != verify.VerdictVersion || v.Activity == "" || basis == basisNone || basis == basisAssertedRefused ||
		(s.policy.RequireTester && !v.TesterBound) {
		return false, basis
	}
	if v.Status == verify.Valid {
		return true, basis
	}
	if v.Status != verify.ValidWithWarnings {
		return false, basis
	}
	explained := false
	for _, reason := range v.Reasons {
		switch reason {
		case verify.TargetBasisAsserted:
			if basis != basisAssertedAccepted {
				return false, basis
			}
			explained = true
		case verify.RevocationUnchecked:
			if !s.unchecked {
				return false, basis
			}
			explained = true
		case verify.IdentityEvidenceUnverified, verify.IdentityLookupFailed, verify.DomainControlUnverified,
			verify.WitnessUnchecked, verify.ExclusionBelowTarget, verify.TesterUnbound:
			// Information only: these occur with plain valid too.
		case verify.IdentityOperatorAttestedReason:
			if s.policy.RequireIndependentIdentity {
				return false, basis
			}
		default:
			// Every other warning (unverified revocation, retired or member
			// signer, mixed script) denies, as does any unknown reason.
			return false, basis
		}
	}
	return explained, basis
}

func (s *Service) evaluate(ctx context.Context, raw []byte, targetCheck, summary bool) result {
	in, ok := parseInput(raw, !summary, targetCheck)
	if !ok {
		return failure(verify.Invalid, inputInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	wire, sourceReason := s.source(ctx, in)
	switch sourceReason {
	case carrierInvalid:
		return failure(verify.Invalid, sourceReason)
	case "":
		// The verifier handles the bundle's wire-format and authentication errors.
	default:
		return failure(verify.Unverifiable, sourceReason)
	}

	b, err := bundle.Decode(wire)
	if err != nil {
		// The verdict of verify.VerifyBytes, which would decode the bytes again.
		return present(verify.Verdict{V: verify.VerdictVersion, Status: verify.Invalid, Reasons: []verify.Reason{verify.SchemaInvalid}})
	}
	if in.grantID != "" && b.Grant.GrantID != in.grantID {
		return failure(verify.Invalid, grantIDMismatch)
	}

	policy := s.policy
	policy.Activity = in.activity
	if s.upstream != nil {
		policy.RevocationStatus = &signedStatus{upstream: s.upstream}
		policy.Revocations, policy.KeyRevocations = nil, nil
	}
	// A second verification after the tester proof must not ask DNS again.
	policy.KeyIdentity = verify.Memoise(policy.KeyIdentity)
	// Let the verifier authenticate the grant and check scope and revocation
	// before disclosing a bundle or signing a challenge for the service.
	if len(s.tester) != 0 {
		policy.RequireTester = false
	}
	at := s.now().UTC()
	verdict := verify.Verify(ctx, b, in.target, at, policy, nil)
	var noProof verify.Reason
	if len(s.tester) != 0 && (verdict.Status == verify.Valid || verdict.Status == verify.ValidWithWarnings) {
		policy.RequireTester = true
		var proof *verify.TesterProof
		// The proof names the exact target, so both sides must check the same text.
		target := withoutQuery(in.target)
		if bytes.Equal(s.tester.Public().(ed25519.PublicKey), b.Grant.Tester.PublicKey) {
			proof, noProof = s.upstream.prove(ctx, wire, b.Grant, target, s.tester, s.now().UTC())
		} else {
			// The core reports this as an invalid tester proof.
			proof = &verify.TesterProof{}
		}
		at = s.now().UTC()
		verdict = verify.Verify(ctx, b, target, at, policy, proof)
	}
	if noProof != "" {
		verdict.Reasons = append(verdict.Reasons, noProof)
	}
	out := present(verdict)
	out.target = in.target
	// The core gives this field only after authenticating the grant and its log
	// proofs. Window and scope may still yield a negative verification.
	authentic := verdict.Untrusted != nil
	if targetCheck && authentic {
		out.OrgID = b.Grant.OrgID
	}
	if targetCheck && (verdict.Status == verify.Valid || verdict.Status == verify.ValidWithWarnings) {
		out.ValidUntil = validUntil(b.Grant, at)
	}
	if summary && authentic {
		out.Grant = describe(b.Grant)
	}
	return out
}
