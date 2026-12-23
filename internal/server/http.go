package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	// bodyTimeout is the time a client has to send a request body.
	bodyTimeout     = 10 * time.Second
	bodiesPerClient = 16
	maxBodies       = 256
	// answerTimeout is the time a client has to take an answer that is ready.
	answerTimeout    = 15 * time.Second
	answersPerClient = 32
	maxAnswers       = 512
	// Verifications of one client, and of all, that use the processor at a time.
	verificationsPerClient = 4
	maxVerifications       = 16
	// maxStarted also counts the verifications that wait for name servers. Each
	// holds a work slot, so there have to be far fewer than slots.
	maxStarted           = 48
	proxyWarningInterval = time.Hour
)

// requestGate holds what limits and watches requests before their handlers run.
// Its zero value is ready for use.
type requestGate struct {
	bodies        clientSlots // bodies that have not arrived in full
	answers       clientSlots // requests that arrived and whose answer is not sent
	verifications clientSlots
	started       clientSlots // verifications, also while they wait for name servers

	members, testers, essential reservedPlaces

	mu     sync.Mutex
	warned map[string]time.Time
}

// reservedPlaces are for one kind of request, and only for when the places that
// everybody can take are gone: otherwise anonymous load could stop a revocation.
type reservedPlaces [3]clientSlots

const (
	forBody = iota
	forAnswer
	forWork
)

// reservation is the right of one request to reserved places. Its zero value is
// no right.
type reservation struct {
	places           *reservedPlaces
	holder           string
	perHolder, total int
}

func (x reservation) take(use int) (release func(), ok bool) {
	if x.places == nil {
		return nil, false
	}
	return x.places[use].take(x.holder, x.perHolder, x.total)
}

// statusQueryRoute has a body limit of its own.
const statusQueryRoute = "POST /v1/revocation-status"

// essentialRoutes need no session or token, and without them nobody could learn
// of a revocation or sign in to make one.
var essentialRoutes = map[string]bool{
	statusQueryRoute: true,
	"GET /v1/log/orgs/{org}/grants/{digest}/revocation": true,
	"GET /v1/log/orgs/{org}/keys/{key}/revocation":      true,
	"GET /login":                        true,
	"GET /v1/login/{provider}":          true,
	"GET /v1/login/{provider}/callback": true,
}

// reservation finds the reserved places of a request. Only a live session or
// token counts, because anybody can send a header that looks like one. Members
// and testers are apart, because anybody can sign up as a tester.
func (s *Server) reservation(r *http.Request, route, client string) reservation {
	if essentialRoutes[route] {
		return reservation{&s.gate.essential, client, 2, 128}
	}
	if x, _, ok, err := s.currentSession(r); err == nil && ok {
		return reservation{&s.gate.members, x.org, 4, 64}
	}
	if token := bearerToken(r); token != "" {
		digest := authz.Digest(token)
		var tester string
		if err := s.state.QueryRowContext(r.Context(), "SELECT tester FROM server_tokens WHERE digest=? AND expires>?",
			digest[:], s.now().Unix()).Scan(&tester); err == nil {
			return reservation{&s.gate.testers, tester, 2, 16}
		}
	}
	return reservation{}
}

// clientSlots counts work in progress for each client and in all, so that one
// client cannot take every place.
type clientSlots struct {
	mu    sync.Mutex
	held  map[string]int
	total int
}

// take reserves a place. The returned function gives it back and may be called
// more than once. One site often holds a whole IPv6 /48, so that counts as well,
// with the share of four clients but at most half of all places.
func (c *clientSlots) take(client string, perClient, total int) (release func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	network := ipv6Site(client)
	if c.held[client] >= perClient || c.total >= total ||
		(network != "" && c.held[network] >= min(4*perClient, total/2)) {
		return nil, false
	}
	if c.held == nil {
		c.held = make(map[string]int)
	}
	c.held[client]++
	if network != "" {
		c.held[network]++
	}
	c.total++
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.total--
		for _, key := range []string{client, network} {
			if c.held[key]--; c.held[key] <= 0 {
				delete(c.held, key)
			}
		}
	}), true
}

// ipv6Site returns the /48 of an IPv6 client key, and nothing for another key.
func ipv6Site(client string) string {
	prefix, err := netip.ParsePrefix(client)
	if err != nil {
		return ""
	}
	return netip.PrefixFrom(prefix.Addr(), 48).Masked().String()
}

// inUse reports the places taken by all clients.
func (c *clientSlots) inUse() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

type requestIDKey struct{}

func requestID(ctx context.Context) string {
	value, _ := ctx.Value(requestIDKey{}).(string)
	return value
}

// statusWriter keeps an answer in memory until send, so that a client that does
// not read it holds up nothing that others need.
type statusWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
	cause  error // behind an internal_error answer, for its class in the log
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *statusWriter) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(data)
}

func (w *statusWriter) send() {
	if w.status == 0 {
		return
	}
	// A writer without a connection has no deadline to set.
	control := http.NewResponseController(w.ResponseWriter)
	control.SetWriteDeadline(time.Now().Add(answerTimeout))
	if w.body.Len() == 0 {
		w.ResponseWriter.WriteHeader(w.status)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(w.body.Len()))
	w.ResponseWriter.WriteHeader(w.status)
	w.ResponseWriter.Write(w.body.Bytes())
	// Without this the last part would go out after the request was counted as done.
	control.Flush()
}

func (s *Server) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	start := s.now()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	r = r.WithContext(context.WithValue(ctx, requestIDKey{}, opaqueID("req")))
	w := &statusWriter{ResponseWriter: out}
	h := w.Header()
	h.Set("X-Request-ID", requestID(r.Context()))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")

	// Route templates avoid logging credentials, query parameters and IDs.
	route := "unmatched"
	var sent func()
	// This runs after the work slot is given back.
	defer func() {
		// The value of a panic can hold private data: log its type only.
		if value := recover(); value != nil {
			if w.status == 0 {
				problem(w, r, http.StatusInternalServerError, "internal_error")
			}
			s.logger.Error("request panic", "request_id", requestID(r.Context()), "route", route,
				"panic_type", fmt.Sprintf("%T", value), "stack", callStack())
		}
		if sent != nil {
			defer sent()
		}
		w.send()
		if w.cause != nil {
			s.logFailure(r.Context(), "request failed", w.cause, "operation", route)
		}
		s.logger.Info("request", "request_id", requestID(r.Context()), "route", route,
			"status", w.status, "duration_ms", time.Since(start).Milliseconds())
	}()

	// A supervisor acts on the answer to a liveness check, so load or a flood
	// must not turn it into a failure.
	alive := r.URL.Path == "/healthz"
	client := clientKey(s.clientIP(r))
	if !alive {
		s.checkForwarding(r)
		if ok, wait := s.ipRate.AllowWait(client, start); !ok {
			rateLimited(w, r, wait)
			return
		}
	}
	if len(r.URL.EscapedPath()) > 1024 || len(r.URL.RawQuery) > 8192 ||
		path.Clean(r.URL.Path) != r.URL.Path || strings.Contains(r.URL.Path, "\\") {
		problem(w, r, http.StatusBadRequest, "invalid_url")
		return
	}
	if r.ContentLength > s.cfg.MaxRequestBytes {
		problem(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	if hasBody(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		problem(w, r, http.StatusBadRequest, "unexpected_body")
		return
	}
	handler, pattern := s.mux.Handler(r)
	if pattern == "" {
		unmatched(w, r, handler)
		return
	}
	route = pattern
	if alive {
		s.mux.ServeHTTP(w, r)
		return
	}
	reserved := sync.OnceValue(func() reservation { return s.reservation(r, pattern, client) })
	// Take a work slot only for a request that has arrived in full: otherwise a
	// few slow clients could hold all of them.
	if hasBody(r) && !s.receiveBody(w, out, r, pattern, client, reserved) {
		return
	}
	// The place for the answer comes before the work, because a change that was
	// made must not be answered with a refusal.
	var ok bool
	if sent, ok = s.gate.answers.take(client, answersPerClient, maxAnswers); !ok {
		if sent, ok = reserved().take(forAnswer); !ok {
			busy(w, r)
			return
		}
	}
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		done, ok := reserved().take(forWork)
		if !ok {
			busy(w, r)
			return
		}
		defer done()
	}
	s.mux.ServeHTTP(w, r)
}

// receiveBody reads the whole body into memory, within the size and time limits.
// conn is the writer of the HTTP server, which knows the connection.
func (s *Server) receiveBody(w, conn http.ResponseWriter, r *http.Request, route, client string, reserved func() reservation) bool {
	release, ok := s.gate.bodies.take(client, bodiesPerClient, maxBodies)
	if !ok {
		if release, ok = reserved().take(forBody); !ok {
			busy(w, r)
			return false
		}
	}
	defer release()
	limit := s.cfg.MaxRequestBytes
	if route == statusQueryRoute {
		limit = min(limit, maxRevocationQuery)
	}
	// A writer without a connection has no deadline to set and nothing to wait for.
	control := http.NewResponseController(conn)
	control.SetReadDeadline(time.Now().Add(bodyTimeout))
	raw, err := io.ReadAll(http.MaxBytesReader(conn, r.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		problem(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	case errors.Is(err, os.ErrDeadlineExceeded):
		w.Header().Set("Connection", "close")
		problem(w, r, http.StatusRequestTimeout, "request_timeout")
		return false
	case err != nil:
		problem(w, r, http.StatusBadRequest, "invalid_request")
		return false
	}
	// The server keeps reading to notice a client that leaves. A deadline that
	// passes then would cancel the work.
	control.SetReadDeadline(time.Time{})
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return true
}

// unmatched answers a request without a route. The mux knows whether another
// method would have one, but says so in plain text.
func unmatched(w http.ResponseWriter, r *http.Request, fallback http.Handler) {
	answer := &discardedAnswer{header: make(http.Header)}
	fallback.ServeHTTP(answer, r)
	if answer.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", answer.header.Get("Allow"))
		problem(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	problem(w, r, http.StatusNotFound, "not_found")
}

type discardedAnswer struct {
	header http.Header
	status int
}

func (a *discardedAnswer) Header() http.Header            { return a.header }
func (a *discardedAnswer) Write(data []byte) (int, error) { return len(data), nil }
func (a *discardedAnswer) WriteHeader(status int)         { a.status = status }

// callStack names the calling functions and lines. Unlike debug.Stack it
// leaves out the argument words, which can hold parts of digests.
func callStack() []string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	var stack []string
	for {
		frame, more := frames.Next()
		stack = append(stack, fmt.Sprintf("%s:%d", frame.Function, frame.Line))
		if !more {
			return stack
		}
	}
}

// logFailure records the class of an error. Its text can hold private data.
func (s *Server) logFailure(ctx context.Context, message string, err error, attrs ...any) {
	state := "live"
	var netErr net.Error // A lookup that timed out need not wrap DeadlineExceeded.
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		state = "deadline"
	case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
		state = "cancelled"
	}
	s.logger.Error(message, append([]any{"request_id", requestID(ctx),
		"error_type", fmt.Sprintf("%T", err), "context", state}, append(attrs, s.failureCause(err)...)...)...)
}

func keepCause(w http.ResponseWriter, err error) {
	if out, ok := w.(*statusWriter); ok {
		out.cause = err
	}
}

func (s *Server) clientIP(r *http.Request) string {
	address, _, _ := s.clientAddress(r)
	return address
}

// clientAddress also returns the configured range that holds the peer, if any,
// and whether that proxy named the client.
func (s *Server) clientAddress(r *http.Request) (client string, proxy netip.Prefix, named bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown", netip.Prefix{}, false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown", netip.Prefix{}, false
	}
	address = address.Unmap().WithZone("")
	for _, proxy := range s.proxies {
		if proxy.Contains(address) {
			// Ingress must overwrite this header with the actual peer address.
			if values := r.Header.Values("X-Real-IP"); len(values) == 1 {
				if forwarded, err := netip.ParseAddr(values[0]); err == nil && forwarded.Zone() == "" {
					return forwarded.Unmap().String(), proxy, true
				}
			}
			return address.String(), proxy, false
		}
	}
	return address.String(), netip.Prefix{}, false
}

// checkForwarding warns about a proxy set-up in which many clients share one
// limit, because the operator would see nothing but 429 answers.
func (s *Server) checkForwarding(r *http.Request) {
	if r.URL.Path == "/readyz" {
		return // A supervisor on the proxy's host asks this directly.
	}
	_, proxy, named := s.clientAddress(r)
	switch {
	case named:
	case proxy.IsValid():
		s.warnHourly("a trusted proxy sends no valid X-Real-IP header, so all its clients share one rate limit; "+
			"have it set the header to the address of the client", "trusted_proxy", proxy.String())
	case r.Header.Get("X-Real-IP") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "":
		s.warnHourly("a peer outside trusted_proxies sends forwarding headers, which are ignored; if it is your proxy, " +
			"add its address to trusted_proxies, because all its clients share one rate limit until then")
	}
}

func (s *Server) warnHourly(message string, attrs ...any) {
	now := s.now()
	s.gate.mu.Lock()
	last, given := s.gate.warned[message]
	due := !given || now.Sub(last) >= proxyWarningInterval
	if due {
		if s.gate.warned == nil {
			s.gate.warned = make(map[string]time.Time)
		}
		s.gate.warned[message] = now
	}
	s.gate.mu.Unlock()
	if due {
		s.logger.Warn(message, attrs...)
	}
}

func (s *Server) accountAllowed(w http.ResponseWriter, r *http.Request, a actor) bool {
	identity := a.id()
	if identity == "" {
		return true
	}
	ok, wait := s.accountRate.AllowWait(identity, s.now())
	if !ok {
		rateLimited(w, r, wait)
	}
	return ok
}

func rateLimited(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	retryAfter(w, wait)
	problem(w, r, http.StatusTooManyRequests, "rate_limited")
}

// busy refuses work that the server has no place for at this moment.
func busy(w http.ResponseWriter, r *http.Request) {
	retryAfter(w, time.Second)
	problem(w, r, http.StatusServiceUnavailable, "busy")
}

// retryAfter rounds up, so that a client that obeys is not too early.
func retryAfter(w http.ResponseWriter, wait time.Duration) {
	seconds := max(1, int64((wait+time.Second-1)/time.Second))
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
}

func problem(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "request_id": requestID(r.Context())})
}

func failed(w http.ResponseWriter, r *http.Request, err error) {
	var refused refusal
	switch {
	case errors.Is(err, store.ErrInconsistent):
		// A damaged log is our fault, whatever else the error wraps.
		keepCause(w, err)
		problem(w, r, http.StatusInternalServerError, "internal_error")
	case errors.As(err, &refused):
		problem(w, r, refused.status, refused.code)
	case errors.Is(err, store.ErrNotFound), errors.Is(err, sql.ErrNoRows):
		problem(w, r, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrConflict):
		problem(w, r, http.StatusConflict, "conflict")
	case errors.Is(err, errInvalid):
		problem(w, r, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, errDNS):
		problem(w, r, http.StatusServiceUnavailable, "dns_unavailable")
	case errors.Is(err, errQuota):
		// Retry-After goes out only with a true time: from here, or set by the
		// caller. Often only a person can make room.
		if limit, ok := errors.AsType[dailyLimitError](err); ok {
			retryAfter(w, limit.wait)
		}
		problem(w, r, http.StatusTooManyRequests, "quota_exceeded")
	case errors.Is(err, errForbidden):
		problem(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, errAdminRole):
		problem(w, r, http.StatusForbidden, "admin_role_required")
	case errors.Is(err, errInitialDomain):
		problem(w, r, http.StatusForbidden, "company_domain_required")
	default:
		keepCause(w, err)
		problem(w, r, http.StatusInternalServerError, "internal_error")
	}
}

var (
	errInvalid       = errors.New("invalid request")
	errForbidden     = errors.New("forbidden")
	errAdminRole     = errors.New("key needs an administrator session")
	errInitialDomain = errors.New("organisation has no domain of its own")
	errDNS           = errors.New("DNS lookup failed")
)

func writeJSON(w http.ResponseWriter, status int, value any) {
	raw, err := canon.Marshal(value)
	if err != nil {
		keepCause(w, err)
		w.Header().Set("Cache-Control", "no-store")
		writeRaw(w, http.StatusInternalServerError, []byte(`{"error":"internal_error"}`))
		return
	}
	writeRaw(w, status, raw)
}

func writeRaw(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(raw)
}

func hasBody(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) != 0
}

func withoutBody(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hasBody(r) {
			problem(w, r, http.StatusBadRequest, "unexpected_body")
			return
		}
		next(w, r)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		problem(w, r, http.StatusUnsupportedMediaType, "expected_json")
		return false
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || canon.DecodeWithLimit(raw, dst, canon.MaxShortArray) != nil {
		problem(w, r, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func encodeURL(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func query(r *http.Request, allowed ...string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errInvalid
	}
	for name, values := range q {
		known := false
		for _, key := range allowed {
			if name == key {
				known = true
				break
			}
		}
		if !known || len(values) != 1 {
			return nil, errInvalid
		}
	}
	return q, nil
}

func index(value string) (int64, error) {
	parsed, err := strconv.ParseUint(value, 10, 53)
	if err != nil || strconv.FormatUint(parsed, 10) != value || parsed > uint64(tlog.MaxTreeSize) {
		return 0, errInvalid
	}
	return int64(parsed), nil
}
