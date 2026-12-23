package monitor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
)

const (
	defaultRetryAfter = time.Minute
	maxRetryAfter     = 2 * time.Minute // A server must not be able to stall the monitor with it.
)

var httpClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func parseEndpoint(raw string, allowQuery bool) (*url.URL, error) {
	bad := errors.New("monitor endpoint must be HTTPS or loopback HTTP without credentials or fragments")
	if len(raw) > MaxEndpointBytes {
		return nil, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") || u.Opaque != "" ||
		(!allowQuery && (u.RawQuery != "" || u.ForceQuery)) {
		return nil, bad
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, bad
	}
	return u, nil
}

// statusError is an HTTP status that is no usable answer. It wraps
// ErrUnavailable or ErrCheck.
type statusError struct {
	kind       error
	code       int
	retryAfter time.Duration
}

func (e *statusError) Error() string { return fmt.Sprintf("%v: HTTP %d", e.kind, e.code) }
func (e *statusError) Unwrap() error { return e.kind }

func hasStatus(err error, codes ...int) bool {
	var answer *statusError
	if errors.As(err, &answer) {
		for _, code := range codes {
			if answer.code == code {
				return true
			}
		}
	}
	return false
}

func retryAfter(header string) time.Duration {
	delay := defaultRetryAfter
	if seconds, err := strconv.ParseUint(header, 10, 31); err == nil {
		delay = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(header); err == nil {
		delay = time.Until(at)
	}
	return min(max(delay, time.Second), maxRetryAfter)
}

func fetch(ctx context.Context, u *url.URL, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("could not construct monitor request")
	}
	req.Header.Set("Accept", "application/json")
	// Ask caches to revalidate so that a fresh poll cannot merely replay a
	// cached earlier response for the latest checkpoint.
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500 {
		return nil, &statusError{ErrUnavailable, resp.StatusCode, retryAfter(resp.Header.Get("Retry-After"))}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{kind: ErrCheck, code: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: HTTP 200 with an answer above the size limit", ErrCheck)
	}
	return raw, nil
}

// Hook sends the monitor's messages to one webhook URL as canonical JSON.
type Hook struct{ url *url.URL }

func Webhook(raw string) (*Hook, error) {
	u, err := parseEndpoint(raw, true)
	if err != nil {
		return nil, err
	}
	return &Hook{u}, nil
}

// Event is a Sink. Delivery is at least once; the event identity is the
// Idempotency-Key. An event with problems has its own identity, because it can
// follow an earlier delivery of the same leaf that did not name them.
func (h *Hook) Event(ctx context.Context, event Event) error {
	identity := fmt.Appendf(nil, "%s\n%d", event.Origin, event.Index)
	for _, problem := range event.Problems {
		identity = fmt.Appendf(identity, "\n%s", problem)
	}
	return h.post(ctx, event, identity, fmt.Sprintf("the event at leaf %d", event.Index))
}

func (h *Hook) Alarm(ctx context.Context, alarm Alarm) error {
	identity := fmt.Appendf(nil, "%s\n%s\n%s", alarm.Origin, alarm.Alarm, alarm.Time.Format(time.RFC3339Nano))
	return h.post(ctx, alarm, identity, "the alarm")
}

func (h *Hook) Heartbeat(ctx context.Context, beat Heartbeat) error {
	identity := fmt.Appendf(nil, "%s\nheartbeat\n%s", beat.Origin, beat.Time.Format(time.RFC3339Nano))
	return h.post(ctx, beat, identity, "the heartbeat")
}

func (h *Hook) post(ctx context.Context, message any, identity []byte, what string) error {
	body, err := canon.Marshal(message)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("could not construct webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("%x", sha256.Sum256(identity)))
	res, err := httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: request failed for %s", ErrDelivery, what)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusRequestTimeout || res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
		return fmt.Errorf("%w: HTTP %d for %s", ErrDelivery, res.StatusCode, what)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d for %s", res.StatusCode, what)
	}
	return nil
}
