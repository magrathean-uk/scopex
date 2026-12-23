package server

import (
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
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type requestIDKey struct{}

func requestID(ctx context.Context) string {
	value, _ := ctx.Value(requestIDKey{}).(string)
	return value
}

type statusWriter struct {
	http.ResponseWriter
	status int
	cause  error // behind an internal_error answer, for its class in the log
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *statusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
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
	defer func() {
		// The value of a panic can hold private data: log its type only.
		if value := recover(); value != nil {
			if w.status == 0 {
				problem(w, r, http.StatusInternalServerError, "internal_error")
			}
			s.logger.Error("request panic", "request_id", requestID(r.Context()), "route", route,
				"panic_type", fmt.Sprintf("%T", value), "stack", callStack())
		}
		if w.cause != nil {
			s.logFailure(r.Context(), "request failed", w.cause, "operation", route)
		}
		s.logger.Info("request", "request_id", requestID(r.Context()), "route", route,
			"status", w.status, "duration_ms", time.Since(start).Milliseconds())
	}()

	// Cap simultaneous work and the size of data accepted by handlers.
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		problem(w, r, http.StatusServiceUnavailable, "busy")
		return
	}
	if !s.ipRate.Allow(clientKey(s.clientIP(r)), start) {
		rateLimited(w, r)
		return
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
	if hasBody(r) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			problem(w, r, http.StatusBadRequest, "unexpected_body")
			return
		}
		r.Body = http.MaxBytesReader(out, r.Body, s.cfg.MaxRequestBytes)
	}
	_, pattern := s.mux.Handler(r)
	if pattern == "" {
		problem(w, r, http.StatusNotFound, "not_found")
		return
	}
	route = pattern
	s.mux.ServeHTTP(w, r)
}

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
		"error_type", fmt.Sprintf("%T", err), "context", state}, attrs...)...)
}

func keepCause(w http.ResponseWriter, err error) {
	if out, ok := w.(*statusWriter); ok {
		out.cause = err
	}
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "unknown"
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	address = address.Unmap().WithZone("")
	for _, proxy := range s.proxies {
		if proxy.Contains(address) {
			// Ingress must overwrite this header with the actual peer address.
			if values := r.Header.Values("X-Real-IP"); len(values) == 1 {
				if forwarded, err := netip.ParseAddr(values[0]); err == nil && forwarded.Zone() == "" {
					return forwarded.Unmap().String()
				}
			}
			break
		}
	}
	return address.String()
}

func (s *Server) accountAllowed(w http.ResponseWriter, r *http.Request, a actor) bool {
	identity := a.id()
	if identity != "" && !s.accountRate.Allow(identity, s.now()) {
		rateLimited(w, r)
		return false
	}
	return true
}

func rateLimited(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "60")
	problem(w, r, http.StatusTooManyRequests, "rate_limited")
}

func problem(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "request_id": requestID(r.Context())})
}

func failed(w http.ResponseWriter, r *http.Request, err error) {
	var refused refusal
	switch {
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
		w.Header().Set("Retry-After", "3600")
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
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		problem(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	}
	if err != nil || canon.Decode(raw, dst) != nil {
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
