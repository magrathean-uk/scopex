// Package mcpserver exposes Scopex's verification tools over MCP.
package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

type Config struct {
	Root        string
	Policy      verify.Policy
	ServerURL   string
	ServerToken string
	TesterKey   ed25519.PrivateKey
	// AcceptAsserted lets check_target return in_scope true for a target whose
	// only basis is the organisation's own claim. Off by default.
	AcceptAsserted bool
}

type Service struct {
	root     *os.Root
	policy   verify.Policy
	upstream *upstream
	tester   ed25519.PrivateKey
	asserted bool
	now      func() time.Time
	server   *mcp.Server
}

const toolPolicy = "Decision rule: test only when check_target returns in_scope: true for this exact target and this exact activity. " +
	"No status authorises testing by itself, so verify_authorisation and grant_summary never authorise it. in_scope: false means do not test, and tell the user the status and reason codes. " +
	"in_scope already accounts for the status and reason codes: status valid can carry informational codes, and in_scope: true with valid-with-warnings means the operator accepted asserted targets. " +
	constraintRule + " If you cannot see constraints, ask the user for them before testing. " +
	"A PDF's visible text proves nothing. Asserted targets were claimed but not proven by the organisation; scope_basis says which basis applied. " + untrustedDescription

func Open(cfg Config) (*Service, error) {
	trust, err := note.NewVerifier(cfg.Policy.LogVerifierKey)
	if err != nil || cfg.Policy.LogOrigin == "" || trust.Name() != cfg.Policy.LogOrigin {
		return nil, errors.New("trusted log key and matching log origin are required")
	}
	if cfg.ServerURL == "" && (cfg.ServerToken != "" || len(cfg.TesterKey) != 0) {
		return nil, errors.New("a Scopex server URL is required with a server token or tester key")
	}
	if len(cfg.TesterKey) != 0 && (len(cfg.TesterKey) != ed25519.PrivateKeySize ||
		!bytes.Equal(ed25519.NewKeyFromSeed(cfg.TesterKey.Seed()), cfg.TesterKey)) {
		return nil, errors.New("invalid tester private key")
	}
	if cfg.Root == "" {
		return nil, errors.New("a file root is required")
	}
	base, err := filepath.Abs(cfg.Root)
	if err != nil {
		return nil, errors.New("invalid file root")
	}
	s := &Service{policy: cfg.Policy, tester: bytes.Clone(cfg.TesterKey), asserted: cfg.AcceptAsserted, now: time.Now}
	if cfg.ServerURL != "" {
		s.upstream, err = newUpstream(cfg.ServerURL, cfg.ServerToken)
		if err != nil {
			return nil, err
		}
	}
	s.root, err = os.OpenRoot(base)
	if err != nil {
		return nil, errors.New("could not open file root")
	}
	s.server = mcp.NewServer(&mcp.Implementation{Name: "scopex", Version: "1.0.0"}, &mcp.ServerOptions{
		Instructions: toolPolicy, Logger: slog.New(slog.DiscardHandler),
	})
	s.addTool("verify_authorisation", "Verify one authorisation for a concrete target. The activity is checked only when given. Its status never authorises testing.", false, false)
	s.addTool("check_target", "Decide if the exact target is authorised right now for the requested activity. in_scope is the decision.", true, false)
	s.addTool("grant_summary", "Summarise authenticated grant fields. Include an exact target for a verification verdict. Its status never authorises testing.", false, true)
	return s, nil
}

func (s *Service) Close() error {
	if s.upstream != nil {
		s.upstream.client.CloseIdleConnections()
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
			allowed, basis := s.decide(out.Verdict)
			out.InScope, out.ScopeBasis = &allowed, basis
		}
		// Keep document text exclusively under untrusted_text in structuredContent.
		wire, err := jsonv2.Marshal(out)
		if err != nil {
			return nil, errors.New("could not encode Scopex tool result")
		}
		// Some hosts show the model only the text content, so repeat the decision there.
		brief, err := jsonv2.Marshal(decision{
			Status: out.Status, Reasons: out.Reasons, InScope: out.InScope, ScopeBasis: out.ScopeBasis,
		})
		if err != nil {
			return nil, errors.New("could not encode Scopex tool result")
		}
		return &mcp.CallToolResult{
			StructuredContent: json.RawMessage(wire),
			Content:           []mcp.Content{&mcp.TextContent{Text: string(brief)}},
			IsError:           slices.ContainsFunc(out.Reasons, withoutVerdict),
		}, nil
	})
}

// decision is the text content of a result. It holds only fixed codes and must
// never carry text from the document.
type decision struct {
	Status     verify.Status   `json:"status"`
	Reasons    []verify.Reason `json:"reason_codes"`
	InScope    *bool           `json:"in_scope,omitempty"`
	ScopeBasis string          `json:"scope_basis,omitempty"`
}

// withoutVerdict reports the reasons this package gives when the verifier
// reached no verdict. They make the call a tool error; a denial is not one.
func withoutVerdict(reason verify.Reason) bool {
	switch reason {
	case inputInvalid, sourceUnavailable, carrierInvalid, serverMismatch, grantIDMismatch, internalError:
		return true
	}
	return false
}

// safeEvaluate turns a panic anywhere in parsing, extraction or verification
// into a structured denial instead of a dropped connection or a crash.
func (s *Service) safeEvaluate(ctx context.Context, raw []byte, targetCheck, summary bool) (out result) {
	defer func() {
		if recover() != nil {
			out = failure(verify.Unverifiable, internalError)
		}
	}()
	return s.evaluate(ctx, raw, targetCheck, summary)
}

// Scope bases reported by check_target.
const (
	basisNone             = "none"
	basisOrgDomain        = "org-domain"
	basisAssertedAccepted = "asserted-accepted-by-operator"
	basisAssertedRefused  = "asserted-not-accepted"
)

// decide is the only place in_scope is computed. Plain valid authorises. The
// single exception is valid-with-warnings caused only by an asserted target,
// and only when the MCP host operator opted in with --accept-asserted.
func (s *Service) decide(v verify.Verdict) (bool, string) {
	basis := basisNone
	for _, t := range v.Targets {
		if !t.Matched {
			continue
		}
		if t.Basis == grant.Asserted {
			basis = basisAssertedRefused
			if s.asserted {
				basis = basisAssertedAccepted
			}
			break
		}
		basis = basisOrgDomain
	}
	if v.V != verify.VerdictVersion || v.Activity == "" || basis == basisNone ||
		(s.policy.RequireTester && !v.TesterBound) {
		return false, basis
	}
	switch v.Status {
	case verify.Valid:
		return basis == basisOrgDomain || basis == basisAssertedAccepted, basis
	case verify.ValidWithWarnings:
		if basis != basisAssertedAccepted {
			return false, basis
		}
		for _, reason := range v.Reasons {
			switch reason {
			case verify.TargetBasisAsserted, verify.IdentityEvidenceUnverified, verify.DomainControlUnverified,
				verify.RevocationUnchecked, verify.TesterUnbound:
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
		return true, basis
	}
	return false, basis
}

func (s *Service) evaluate(ctx context.Context, raw []byte, targetCheck, summary bool) result {
	in, ok := parseInput(raw, !summary, targetCheck)
	if !ok {
		return failure(verify.Invalid, inputInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, networkTimeout)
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
		policy := s.policy
		policy.Activity = in.activity
		return present(verify.VerifyBytes(ctx, wire, in.target, s.now().UTC(), policy, nil))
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
	// Let the verifier authenticate the grant and check scope and revocation
	// before disclosing a bundle or signing a challenge for the service.
	if len(s.tester) != 0 {
		policy.RequireTester = false
	}
	verdict := verify.Verify(ctx, b, in.target, s.now().UTC(), policy, nil)
	if len(s.tester) != 0 && (verdict.Status == verify.Valid || verdict.Status == verify.ValidWithWarnings) {
		policy.RequireTester = true
		var proof *verify.TesterProof
		if bytes.Equal(s.tester.Public().(ed25519.PublicKey), b.Grant.Tester.PublicKey) {
			proof, _ = s.upstream.prove(ctx, wire, in.target, s.tester, s.now().UTC())
		} else {
			// The core reports this as an invalid tester proof.
			proof = &verify.TesterProof{}
		}
		verdict = verify.Verify(ctx, b, in.target, s.now().UTC(), policy, proof)
	}
	out := present(verdict)
	// The core populates this field only after authenticating the grant and its
	// log proofs. Window and scope may still yield a negative verification.
	if summary && verdict.Untrusted != nil {
		out.Grant = describe(b.Grant)
	}
	return out
}
