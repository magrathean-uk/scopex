package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	json "encoding/json/v2"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxIDToken       = 32 << 10
	jwksTTL          = 10 * time.Minute
	jwksGrace        = time.Hour // keys stay usable this long after jwksTTL while no refresh succeeds
	jwksTimeout      = 5 * time.Second
	rotationInterval = 15 * time.Second
)

func equalDigestClaim(claim, value string) bool {
	hash := sha256.Sum256([]byte(value))
	expected := base64.RawURLEncoding.EncodeToString(hash[:sha256.Size/2])
	return value != "" && subtle.ConstantTimeCompare([]byte(claim), []byte(expected)) == 1
}

func object(raw []byte) (claims, bool) {
	var m claims
	err := json.Unmarshal(raw, &m)
	return m, err == nil && m != nil
}

func decodePart(raw string) ([]byte, bool) {
	result, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return result, err == nil && base64.RawURLEncoding.EncodeToString(result) == raw
}

func (p *Provider) validate(ctx context.Context, token, nonce, code, access string, now time.Time) (claims, error) {
	if len(token) > maxIDToken {
		return nil, tokenInvalid("token_format")
	}
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 {
		return nil, tokenInvalid("token_format")
	}
	hdr, headerOK := decodePart(parts[0])
	body, bodyOK := decodePart(parts[1])
	signature, sigOK := decodePart(parts[2])
	if !headerOK || !bodyOK || !sigOK || len(hdr) > 2048 || len(signature) > 1024 {
		return nil, tokenInvalid("token_format")
	}
	head, ok := object(hdr)
	keyID := field[string](head, "kid")
	typ := field[string](head, "typ")
	if !ok || field[string](head, "alg") != "RS256" || keyID == "" || len(keyID) > 256 ||
		(head["typ"] != nil && !strings.EqualFold(typ, "JWT")) || head["crit"] != nil || head["b64"] != nil {
		return nil, tokenInvalid("token_header")
	}
	c, ok := object(body)
	if !ok {
		return nil, tokenInvalid("token_format")
	}
	if err := p.checkClaims(c, nonce, code, access, now); err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	issuer := field[string](c, "iss")
	keys, err := p.keys.forID(ctx, keyID, now, false)
	if err != nil {
		return nil, err
	}
	if p.verifyKeys(keys, issuer, digest, signature) {
		return c, nil
	}
	keys, err = p.keys.forID(ctx, keyID, now, true)
	if err != nil {
		return nil, err
	}
	if !p.verifyKeys(keys, issuer, digest, signature) {
		return nil, tokenInvalid("signature")
	}
	return c, nil
}

func (p *Provider) checkClaims(c claims, nonce, code, access string, now time.Time) error {
	issuer := field[string](c, "iss")
	expected := p.config.Issuer
	if p.config.Kind == "entra" {
		tenant := field[string](c, "tid")
		if !tenantUUID.MatchString(tenant) {
			return tokenInvalid("tenant")
		}
		if tenant == personalTenant {
			return notEligible("personal_account")
		}
		expected = strings.ReplaceAll(expected, "{tenantid}", tenant)
	}
	if issuer != expected && !(p.config.Kind == "google" && issuer == "accounts.google.com") {
		return tokenInvalid("issuer")
	}
	aud := field[string](c, "aud")
	if aud == "" {
		auds := field[[]string](c, "aud")
		if len(auds) != 1 {
			return tokenInvalid("audience")
		}
		aud = auds[0]
	}
	// Only the configured application audience is trusted.
	if aud != p.config.ClientID || (c["azp"] != nil && field[string](c, "azp") != p.config.ClientID) {
		return tokenInvalid("audience")
	}
	if sub := field[string](c, "sub"); sub == "" || len(sub) > 255 {
		return tokenInvalid("subject")
	}
	exp, iat := field[int64](c, "exp"), field[int64](c, "iat")
	if exp <= now.Unix() || iat <= 0 || iat >= exp || iat > now.Add(time.Minute).Unix() {
		return tokenInvalid("clock")
	}
	if c["nbf"] != nil {
		nbf := field[int64](c, "nbf")
		if nbf <= 0 || nbf >= exp || nbf > now.Add(time.Minute).Unix() {
			return tokenInvalid("clock")
		}
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(field[string](c, "nonce")), []byte(nonce)) != 1 {
		return tokenInvalid("nonce")
	}
	if (c["at_hash"] != nil && !equalDigestClaim(field[string](c, "at_hash"), access)) ||
		(c["c_hash"] != nil && !equalDigestClaim(field[string](c, "c_hash"), code)) {
		return tokenInvalid("token_hash")
	}
	return nil
}

func (p *Provider) verifyKeys(keys []jwk, issuer string, digest [32]byte, signature []byte) bool {
	for _, key := range keys {
		if p.config.Kind == "entra" && key.issuer != entraIssuer && key.issuer != issuer {
			continue
		}
		if rsa.VerifyPKCS1v15(key.public, crypto.SHA256, digest[:], signature) == nil {
			return true
		}
	}
	return false
}

type jwk struct {
	public *rsa.PublicKey
	issuer string
}

// keyCache holds the provider's published signing keys. One load runs at a time
// and serves everybody who waits for it.
type keyCache struct {
	uri          string
	client       *http.Client
	mu           sync.Mutex
	keys         map[string][]jwk
	expires      time.Time
	loading      *keyLoad
	failure      error     // of the last load, while nextLoad is in force
	nextLoad     time.Time // back-off after a failed load
	nextRotation time.Time
}

type keyLoad struct {
	done chan struct{} // closed when keys and err are final
	keys map[string][]jwk
	err  error
}

func (c *keyCache) forID(ctx context.Context, id string, now time.Time, rotate bool) ([]jwk, error) {
	c.mu.Lock()
	if (rotate && now.Before(c.nextRotation)) || (!rotate && now.Before(c.expires)) {
		defer c.mu.Unlock()
		return c.keys[id], nil
	}
	load, err := c.loading, c.failure
	if load == nil && !now.Before(c.nextLoad) {
		load = &keyLoad{done: make(chan struct{})}
		c.loading = load
		go c.load(load, now, rotate)
	}
	c.mu.Unlock()
	if load != nil {
		select {
		case <-load.done:
		case <-ctx.Done():
			return nil, unavailable("jwks", 0)
		}
		if load.err == nil {
			return load.keys[id], nil
		}
		err = load.err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !rotate && now.Before(c.expires.Add(jwksGrace)) {
		return c.keys[id], nil
	}
	return nil, err
}

// load is not bound to the request that started it: others may be waiting, and
// a browser that disconnects must not fail their sign-ins.
func (c *keyCache) load(load *keyLoad, now time.Time, rotate bool) {
	ctx, cancel := context.WithTimeout(context.Background(), jwksTimeout)
	defer cancel()
	load.keys, load.err = c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if load.err != nil {
		c.failure, c.nextLoad = load.err, now.Add(time.Second)
	} else {
		c.keys, c.expires = load.keys, now.Add(jwksTTL)
		c.failure, c.nextLoad = nil, time.Time{}
		// Only a rotation limits the next one. After an ordinary load an
		// unrecognised key ID can still refresh the keys at once.
		if rotate {
			c.nextRotation = now.Add(rotationInterval)
		}
	}
	c.loading = nil
	close(load.done)
}

func (c *keyCache) fetch(ctx context.Context) (map[string][]jwk, error) {
	var document struct {
		Keys []struct {
			ID     string   `json:"kid"`
			Type   string   `json:"kty"`
			Use    string   `json:"use"`
			Ops    []string `json:"key_ops"`
			Alg    string   `json:"alg"`
			N      string   `json:"n"`
			E      string   `json:"e"`
			Issuer string   `json:"issuer"`
		} `json:"keys"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.uri, nil)
	if err != nil {
		return nil, unavailable("jwks", 0)
	}
	req.Header.Set("Accept", "application/json")
	status, raw, err := request(c.client, req)
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &document) != nil || len(document.Keys) > 128 {
		return nil, unavailable("jwks", status)
	}
	keys := make(map[string][]jwk, len(document.Keys))
	for _, key := range document.Keys {
		if key.Type != "RSA" || key.ID == "" || len(key.ID) > 256 ||
			(key.Use != "" && key.Use != "sig") || (key.Alg != "" && key.Alg != "RS256") ||
			(key.Ops != nil && (len(key.Ops) != 1 || key.Ops[0] != "verify")) {
			continue
		}
		n, nok := decodePart(key.N)
		e, eok := decodePart(key.E)
		if !nok || !eok || len(n) < 256 || len(n) > 1024 || n[0] == 0 || len(e) == 0 || len(e) > 4 || e[0] == 0 {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e).Int64()
		if exponent > 1<<31-1 || exponent < 3 || exponent%2 == 0 || modulus.Bit(0) == 0 || modulus.BitLen() < 2048 {
			continue
		}
		if len(keys[key.ID]) >= 4 {
			return nil, unavailable("jwks", status)
		}
		keys[key.ID] = append(keys[key.ID], jwk{public: &rsa.PublicKey{N: modulus, E: int(exponent)}, issuer: key.Issuer})
	}
	if len(keys) == 0 {
		return nil, unavailable("jwks", status)
	}
	return keys, nil
}
