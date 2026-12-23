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
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
)

var httpClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func parseEndpoint(raw string, allowQuery bool) (*url.URL, error) {
	bad := errors.New("monitor endpoint must be HTTPS or loopback HTTP without credentials or fragments")
	if len(raw) > 4096 {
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
		return nil, ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d", ErrCheck, resp.StatusCode)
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

// Webhook builds a sink that sends each event's canonical JSON over HTTP.
// Delivery is at least once; the event identity is the Idempotency-Key.
func Webhook(raw string) (Sink, error) {
	u, err := parseEndpoint(raw, true)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, event Event) error {
		body, err := canon.Marshal(event)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
		if err != nil {
			return errors.New("could not construct webhook request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s\n%d", event.Origin, event.Index))))
		res, err := httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: request failed; the event at leaf %d is waiting", ErrDelivery, event.Index)
		}
		defer res.Body.Close()
		if res.StatusCode == http.StatusRequestTimeout || res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
			return fmt.Errorf("%w: HTTP %d; the event at leaf %d is waiting", ErrDelivery, res.StatusCode, event.Index)
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return fmt.Errorf("webhook returned HTTP %d for the event at leaf %d", res.StatusCode, event.Index)
		}
		return nil
	}, nil
}
