package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	networkTimeout = 8 * time.Second
	requestTimeout = 3 * time.Second
	maxURLBytes    = 2048
)

var errUpstream = errors.New("Scopex request failed")

// origin accepts only an origin, with local HTTP confined to loopback IPs.
func origin(raw string) (string, error) {
	invalid := errors.New("must be an HTTPS origin or a loopback HTTP origin")
	if len(raw) > maxURLBytes || strings.ContainsAny(raw, "?#") {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil ||
		u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		if u.Scheme == "http" && !addr.IsLoopback() {
			return "", invalid
		}
		host = addr.String()
	} else {
		if u.Scheme != "https" || strings.ContainsAny(u.Host, "[]%") {
			return "", invalid
		}
		host, _, err = grant.NormalizeDomain(host)
		if err != nil {
			return "", invalid
		}
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return "", invalid
		}
		port = strconv.FormatUint(p, 10)
	}
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host, nil
}

type upstream struct {
	base   string
	token  string
	client *http.Client
	log    *slog.Logger
}

func newUpstream(raw, token string) (*upstream, error) {
	base, err := origin(raw)
	if err != nil {
		return nil, fmt.Errorf("--server-url: %w", err)
	}
	if token != "" {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(decoded) != 32 || len(token) != 43 {
			return nil, errors.New("--server-token-file: not a Scopex bearer token")
		}
	}
	t := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: requestTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    requestTimeout,
		ResponseHeaderTimeout:  requestTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
	}
	return &upstream{
		base: base, token: token, log: slog.New(slog.DiscardHandler),
		client: &http.Client{
			Transport: t,
			Timeout:   requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// fail logs a failed call. The route is the template, never the path, which can
// hold a grant ID, and the class never quotes the error, which can hold the URL.
func (u *upstream) fail(route string, status int, class string) error {
	u.log.Warn("Scopex service call failed", "route", route, "status", status, "class", class)
	return errUpstream
}

func errorClass(err error) string {
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	var timeout net.Error
	var connection *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &certificate):
		return "certificate"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &connection):
		return "connection"
	}
	return "other"
}

func (u *upstream) request(ctx context.Context, method, route, path string, body []byte, limit int, private bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, u.fail(route, 0, "request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if private {
		req.Header.Set("Authorization", "Bearer "+u.token)
	}
	res, err := u.client.Do(req)
	if err != nil {
		return nil, u.fail(route, 0, errorClass(err))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, u.fail(route, res.StatusCode, "status")
	}
	if res.ContentLength > int64(limit) {
		return nil, u.fail(route, res.StatusCode, "too-large")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, u.fail(route, res.StatusCode, errorClass(err))
	}
	if len(data) > limit {
		return nil, u.fail(route, res.StatusCode, "too-large")
	}
	return data, nil
}

func (u *upstream) bundle(ctx context.Context, id string) ([]byte, error) {
	const route = "/v1/grants/{grant_id}/bundle"
	if u.token == "" {
		return nil, u.fail(route, 0, "no-server-token")
	}
	return u.request(ctx, http.MethodGet, route, "/v1/grants/"+id+"/bundle", nil, canon.MaxJSONBytes, true)
}

func (u *upstream) prove(ctx context.Context, wire []byte, target string, key ed25519.PrivateKey, now time.Time) (*verify.TesterProof, error) {
	const nonceRoute, verifyRoute = "/v1/verify/nonce", "/v1/verify"
	data, err := u.request(ctx, http.MethodGet, nonceRoute, nonceRoute, nil, 1024, false)
	if err != nil {
		return nil, err
	}
	var challenge struct {
		Nonce   []byte    `json:"nonce"`
		Expires time.Time `json:"expires_at"`
	}
	if canon.Decode(data, &challenge) != nil || len(challenge.Nonce) != len(verify.TesterNonce{}) ||
		!grant.ValidInstant(challenge.Expires) || !challenge.Expires.After(now) || challenge.Expires.After(now.Add(6*time.Minute)) {
		return nil, u.fail(nonceRoute, http.StatusOK, "invalid-answer")
	}
	nonce := verify.TesterNonce(challenge.Nonce)
	if nonce == (verify.TesterNonce{}) {
		return nil, u.fail(nonceRoute, http.StatusOK, "invalid-answer")
	}
	proof := &verify.TesterProof{ExpectedNonce: nonce, Signature: ed25519.Sign(key, verify.TesterMessage(nonce))}
	// Matching ignores the query of a URL target, and a query can hold a session
	// token. A verified target holds "?" only where its query starts.
	target, _, _ = strings.Cut(target, "?")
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
		return nil, errUpstream
	}
	// Keep the original bytes of the signed grant inside the outgoing bundle.
	body := append(make([]byte, 0, len(wire)+len(args)+10), `{"bundle":`...)
	body = append(body, wire...)
	body = append(body, ',')
	body = append(body, args[1:]...)
	data, err = u.request(ctx, http.MethodPost, verifyRoute, verifyRoute, body, 256<<10, false)
	if err != nil {
		return nil, err
	}
	var result verify.Verdict
	if canon.Decode(data, &result) != nil || result.V != verify.VerdictVersion || !result.TesterBound ||
		(result.Status != verify.Valid && result.Status != verify.ValidWithWarnings) {
		return nil, u.fail(verifyRoute, http.StatusOK, "proof-not-accepted")
	}
	return proof, nil
}

// signedStatus asks the configured server for a signed revocation status
// (docs/WIRE.md, "Signed revocation status"). The core verifier authenticates
// the answer against the pinned log key; this client only transports it. One
// instance belongs to one tool call, so a second local verification after a
// tester proof reuses the same observation instead of asking again.
type signedStatus struct {
	upstream *upstream
	query    []byte
	status   verify.RevocationStatus
	err      error
}

const revocationStatusPath = "/v1/revocation-status"

func (s *signedStatus) LookupRevocations(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
	body, err := canon.Marshal(q)
	if err != nil {
		return verify.RevocationStatus{}, errUpstream
	}
	if s.query != nil && bytes.Equal(s.query, body) {
		return s.status, s.err
	}
	s.query = body
	s.status, s.err = verify.RevocationStatus{}, errUpstream
	data, err := s.upstream.request(ctx, http.MethodPost, revocationStatusPath, revocationStatusPath, body, verify.MaxRevocationStatusBytes, false)
	if err != nil {
		return s.status, s.err
	}
	status, err := verify.DecodeRevocationStatus(data)
	if err != nil {
		s.err = s.upstream.fail(revocationStatusPath, http.StatusOK, "invalid-answer")
		return s.status, s.err
	}
	s.status, s.err = status, nil
	return s.status, nil
}
