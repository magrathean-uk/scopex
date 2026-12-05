package anchor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const requestTimeout = 10 * time.Second

var anchorHTTP = &http.Client{
	Timeout: requestTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// endpoint validates operator-supplied network destinations once, before use.
func endpoint(raw string) (*url.URL, error) {
	bad := errors.New("endpoint must use HTTPS or loopback HTTP, without credentials, query or fragment")
	if len(raw) > 2048 {
		return nil, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || u.Opaque != "" {
		return nil, bad
	}
	host := u.Hostname()
	addr, _ := netip.ParseAddr(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && addr.IsLoopback()) {
		return nil, bad
	}
	return u, nil
}

// httpRequest bounds wall time, response size and redirects. Remote error
// messages and endpoint values are deliberately excluded from errors.
func httpRequest(ctx context.Context, method, target string, body []byte, accept, media string, limit int64) ([]byte, int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, 0, nil, errors.New("could not construct HTTP request")
	}
	req.Header.Set("Accept", accept)
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	res, err := anchorHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, nil, ctx.Err()
		}
		return nil, 0, nil, errors.New("anchor HTTP request failed")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, res.StatusCode, nil, errors.New("anchor HTTP response exceeded its read or size limit")
	}
	return data, res.StatusCode, res.Header, nil
}
