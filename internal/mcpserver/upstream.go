package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/remote"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	// CallTimeout bounds one tool call. It has room for every step that waits:
	// the bundle request or the PDF, the DNS check, the revocation status, the
	// nonce and the proof. A smaller total would deny for lack of time while each
	// step keeps its own limit.
	CallTimeout = 4*remote.RequestTimeout + verify.DefaultDNSTimeout

	// The server sets a nonce to expire five minutes after its own time. The
	// verifier accepts the same difference between two clocks.
	nonceLifetime = 5 * time.Minute
	clockSkew     = 5 * time.Minute

	// maxVerdictBytes bounds the verdict that the server returns for a proof. A
	// verdict can list all 500 exclusions of a grant (grant.MaxTargets), each with
	// a path of 2048 bytes that JSON escapes can double: about 2.2 MiB in total.
	maxVerdictBytes = 3 << 20
)

// upstream makes the calls to the configured server and logs those that fail.
type upstream struct {
	*remote.Client
	token string
	log   *slog.Logger
}

func newUpstream(raw, token string) (*upstream, error) {
	client, err := remote.New(raw)
	if err != nil {
		return nil, fmt.Errorf("--server-url: %w", err)
	}
	if token != "" {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(decoded) != 32 || len(token) != 43 {
			return nil, errors.New("--server-token-file: not a Scopex bearer token")
		}
	}
	return &upstream{Client: client, token: token, log: slog.New(slog.DiscardHandler)}, nil
}

// report logs a failed call. The route is the template, never the path, which
// can hold a grant ID.
func (u *upstream) report(route string, err error) {
	failed := &remote.Error{Class: "other"}
	errors.As(err, &failed)
	u.log.Warn("Scopex service call failed", "route", route, "status", failed.Status, "class", failed.Class)
}

func (u *upstream) request(ctx context.Context, route string, r remote.Request) ([]byte, error) {
	data, err := u.Do(ctx, r)
	if err != nil {
		u.report(route, err)
	}
	return data, err
}

func (u *upstream) bundle(ctx context.Context, id string) ([]byte, error) {
	const route = "/v1/grants/{grant_id}/bundle"
	if u.token == "" {
		err := &remote.Error{Kind: remote.ErrRefused, Class: "no-server-token"}
		u.report(route, err)
		return nil, err
	}
	return u.request(ctx, route, remote.Request{Method: http.MethodGet, Path: "/v1/grants/" + id + "/bundle",
		Token: u.token, Limit: canon.MaxJSONBytes})
}

// prove answers a nonce of the configured server with the tester key and lets
// the server check the answer. Without a proof it returns the cause.
//
// The signature names the server that the operator configured, the grant and the
// target. None of them comes from the server's answer, so a nonce that the
// server got from another verifier leads to a signature that is useless there.
func (u *upstream) prove(ctx context.Context, wire []byte, g grant.Grant, target string, key ed25519.PrivateKey, now time.Time) (*verify.TesterProof, verify.Reason) {
	const nonceRoute, verifyRoute = "/v1/verify/nonce", "/v1/verify"
	unusable := func(route, class string, cause verify.Reason) (*verify.TesterProof, verify.Reason) {
		u.report(route, &remote.Error{Kind: remote.ErrInvalidAnswer, Status: http.StatusOK, Class: class})
		return nil, cause
	}
	data, err := u.request(ctx, nonceRoute, remote.Request{Method: http.MethodGet, Path: nonceRoute, Limit: 1024})
	if err != nil {
		return nil, proofCause(err)
	}
	var challenge struct {
		Nonce   []byte    `json:"nonce"`
		Expires time.Time `json:"expires_at"`
	}
	if canon.Decode(data, &challenge) != nil || len(challenge.Nonce) != len(verify.TesterNonce{}) ||
		!grant.ValidInstant(challenge.Expires) {
		return unusable(nonceRoute, "invalid-answer", testerProofUnavailable)
	}
	nonce := verify.TesterNonce(challenge.Nonce)
	if nonce == (verify.TesterNonce{}) {
		return unusable(nonceRoute, "invalid-answer", testerProofUnavailable)
	}
	if !challenge.Expires.After(now.Add(nonceLifetime-clockSkew)) || challenge.Expires.After(now.Add(nonceLifetime+clockSkew)) {
		return unusable(nonceRoute, "clock", testerProofClock)
	}
	digest, err := g.Digest()
	if err != nil {
		return nil, testerProofUnavailable
	}
	message := verify.TesterMessage(nonce, u.Origin(), digest, target)
	if message == nil {
		return nil, testerProofUnavailable
	}
	proof := &verify.TesterProof{ExpectedNonce: nonce, Audience: u.Origin(), Signature: ed25519.Sign(key, message)}
	request := struct {
		Target string `json:"target"`
		Proof  struct {
			Nonce     []byte `json:"nonce"`
			Signature []byte `json:"signature"`
		} `json:"tester_proof"`
	}{Target: target}
	request.Proof.Nonce, request.Proof.Signature = nonce[:], proof.Signature
	args, err := json.Marshal(request)
	if err != nil {
		return nil, testerProofUnavailable
	}
	// Keep the original bytes of the signed grant inside the outgoing bundle.
	body := append(make([]byte, 0, len(wire)+len(args)+10), `{"bundle":`...)
	body = append(body, wire...)
	body = append(body, ',')
	body = append(body, args[1:]...)
	data, err = u.request(ctx, verifyRoute, remote.Request{Method: http.MethodPost, Path: verifyRoute, Body: body, Limit: maxVerdictBytes})
	if err != nil {
		return nil, proofCause(err)
	}
	var result verify.Verdict
	if canon.Decode(data, &result) != nil || result.V != verify.VerdictVersion {
		return unusable(verifyRoute, "invalid-answer", testerProofUnavailable)
	}
	if !result.TesterBound || (result.Status != verify.Valid && result.Status != verify.ValidWithWarnings) {
		return unusable(verifyRoute, "proof-not-accepted", testerProofRefused)
	}
	return proof, ""
}

func proofCause(err error) verify.Reason {
	switch {
	case errors.Is(err, remote.ErrRateLimited):
		return testerProofRateLimited
	case errors.Is(err, remote.ErrRefused):
		return testerProofRefused
	}
	return testerProofUnavailable
}

// withoutQuery cuts the query of a URL target. Matching ignores it, and it can
// hold a session token that the server must not get. A verified target holds "?"
// only where its query starts.
func withoutQuery(target string) string {
	target, _, _ = strings.Cut(target, "?")
	return target
}

// signedStatus asks the configured server for a signed revocation status. One
// instance belongs to one tool call, so a second local verification after a
// tester proof reuses the same observation instead of asking again.
type signedStatus struct {
	upstream *upstream
	query    []byte
	status   verify.RevocationStatus
	err      error
}

func (s *signedStatus) LookupRevocations(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
	asked, err := canon.Marshal(q)
	if err != nil {
		return verify.RevocationStatus{}, err
	}
	if s.query == nil || !bytes.Equal(s.query, asked) {
		s.query = asked
		s.status, s.err = s.upstream.LookupRevocations(ctx, q)
		if s.err != nil {
			s.upstream.report(remote.RevocationStatusPath, s.err)
		}
	}
	return s.status, s.err
}
