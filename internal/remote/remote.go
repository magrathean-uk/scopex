// Package remote asks a Scopex server from outside. It follows no redirects,
// bounds the time and the size of every answer, and speaks HTTPS, or HTTP to a
// loopback address only. An answer is data: the caller verifies it.
package remote

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	// RequestTimeout bounds one request, from the name lookup to the last byte.
	RequestTimeout = 3 * time.Second
	// InteractiveTimeout is the bound for a command that a person started. It is
	// longer than the 25 seconds that scopexd gives itself for a request.
	InteractiveTimeout = 30 * time.Second
	// MaxOriginBytes bounds the text of an origin.
	MaxOriginBytes = 2048
	// RevocationStatusPath is the route for the signed revocation status.
	RevocationStatusPath = "/v1/revocation-status"

	maxErrorBytes = 4 << 10
	maxRetryAfter = 31 * 24 * time.Hour
)

// Every failed call matches exactly one of these with errors.Is.
var (
	ErrUnreachable   = errors.New("the server could not be reached or could not answer, check its address and try again")
	ErrRateLimited   = errors.New("the server takes no more requests from here for now, try again in a minute")
	ErrRefused       = errors.New("the server refused the request, check that its address is that of a Scopex server")
	ErrInvalidAnswer = errors.New("the answer of the server is not usable")
)

// Error adds to the kind of failure what is safe to log. It never holds the
// path, which can name a grant, the body, or free text from the server.
type Error struct {
	Kind   error
	Status int    // the HTTP status, 0 if there was no answer
	Class  string // the cause in one word, for example "timeout"

	// What the server said about a refusal, as far as it has the form of the
	// API: one word, the wrong field of a draft, and the time to wait.
	Code       string
	Field      *grant.FieldError
	RetryAfter time.Duration
}

func (e *Error) Error() string { return e.Kind.Error() }
func (e *Error) Unwrap() error { return e.Kind }

// ParseOrigin accepts only an origin and returns its one normal form, with
// plain HTTP confined to loopback IP addresses.
func ParseOrigin(raw string) (string, error) {
	invalid := errors.New("must be an HTTPS origin or a loopback HTTP origin")
	if len(raw) > MaxOriginBytes || strings.ContainsAny(raw, "?#") {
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

// Client talks to one server.
type Client struct {
	origin string
	client *http.Client
}

var _ verify.RevocationStatusLookup = (*Client)(nil)

// New makes a client for an origin such as https://scopex.example.test.
func New(origin string) (*Client, error) { return NewWithTimeout(origin, RequestTimeout) }

// NewWithTimeout is New with another bound for one request.
func NewWithTimeout(origin string, timeout time.Duration) (*Client, error) {
	base, err := ParseOrigin(origin)
	if err != nil {
		return nil, err
	}
	t := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
	}
	return &Client{origin: base, client: &http.Client{
		Transport: t,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

// Origin returns the server's origin as the caller configured it, in normal form.
func (c *Client) Origin() string { return c.origin }

// CloseIdleConnections ends connections that are kept for later requests.
func (c *Client) CloseIdleConnections() { c.client.CloseIdleConnections() }

// Request is one call to the server.
type Request struct {
	Method string
	Path   string
	Body   []byte // JSON, or nil
	Token  string // bearer token, or empty
	Limit  int    // largest accepted answer in bytes
}

// Do sends a request and returns the body of a 200 or 201 answer. A failure is
// an *Error.
func (c *Client) Do(ctx context.Context, r Request) ([]byte, error) {
	data, _, err := c.DoStatus(ctx, r)
	return data, err
}

// DoStatus is Do for a route on which 200 and 201 mean different things. It also
// returns the HTTP status.
func (c *Client) DoStatus(ctx context.Context, r Request) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, r.Method, c.origin+r.Path, bytes.NewReader(r.Body))
	if err != nil {
		return nil, 0, &Error{Kind: ErrRefused, Class: "request"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	if r.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, 0, &Error{Kind: ErrUnreachable, Class: errorClass(err)}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		return nil, res.StatusCode, refusal(res)
	}
	if res.ContentLength > int64(r.Limit) {
		return nil, res.StatusCode, &Error{Kind: ErrInvalidAnswer, Status: res.StatusCode, Class: "too-large"}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(r.Limit)+1))
	if err != nil {
		return nil, res.StatusCode, &Error{Kind: ErrUnreachable, Status: res.StatusCode, Class: errorClass(err)}
	}
	if len(data) > r.Limit {
		return nil, res.StatusCode, &Error{Kind: ErrInvalidAnswer, Status: res.StatusCode, Class: "too-large"}
	}
	return data, res.StatusCode, nil
}

var (
	errorWord = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	fieldPath = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
)

// refusal describes an answer that is not a success. Of the body it keeps only
// words in the form that the API uses, so that a server cannot put text on the
// screen or into a log.
func refusal(res *http.Response) *Error {
	failed := &Error{Kind: ErrRefused, Status: res.StatusCode, Class: "status"}
	switch {
	case res.StatusCode == http.StatusTooManyRequests:
		failed.Kind = ErrRateLimited
	case res.StatusCode >= 500:
		failed.Kind = ErrUnreachable
	}
	if seconds, err := strconv.ParseUint(res.Header.Get("Retry-After"), 10, 32); err == nil {
		failed.RetryAfter = min(time.Duration(seconds)*time.Second, maxRetryAfter)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxErrorBytes))
	var members map[string]jsontext.Value
	if err != nil || canon.Decode(raw, &members) != nil {
		return failed
	}
	word := func(name string, form *regexp.Regexp) string {
		var text string
		if canon.Decode(members[name], &text) != nil || !form.MatchString(text) {
			return ""
		}
		return text
	}
	failed.Code = word("error", errorWord)
	if field := word("field", fieldPath); field != "" {
		failed.Field = &grant.FieldError{Field: field, Index: -1, Reason: word("reason", errorWord)}
		var index int
		if canon.Decode(members["index"], &index) == nil && index >= 0 {
			failed.Field.Index = index
		}
	}
	return failed
}

// errorClass names a cause without quoting the error, which can hold the URL.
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

// LookupRevocations asks for a signed revocation status (docs/WIRE.md, "Signed
// revocation status"). It only transports the answer: the verifier
// authenticates it against the pinned log key.
func (c *Client) LookupRevocations(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
	body, err := canon.Marshal(q)
	if err != nil {
		return verify.RevocationStatus{}, &Error{Kind: ErrRefused, Class: "request"}
	}
	data, err := c.Do(ctx, Request{Method: http.MethodPost, Path: RevocationStatusPath, Body: body, Limit: verify.MaxRevocationStatusBytes})
	if err != nil {
		return verify.RevocationStatus{}, err
	}
	status, err := verify.DecodeRevocationStatus(data)
	if err != nil {
		return verify.RevocationStatus{}, &Error{Kind: ErrInvalidAnswer, Status: http.StatusOK, Class: "invalid-answer"}
	}
	return status, nil
}
