// Package oidc validates organisation identities from configured OpenID providers.
package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/grant"
)

const (
	googleScope    = "https://www.googleapis.com/auth/admin.directory.user.readonly"
	entraScope     = "https://graph.microsoft.com/User.Read"
	entraIssuer    = "https://login.microsoftonline.com/{tenantid}/v2.0"
	personalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	globalAdmin    = "62e90394-69f5-4237-9190-012177145e10"
	securityAdmin  = "194ae4cb-b126-40b2-bd5b-6091b380977d"
)

var (
	ErrIdentity = errors.New("identity provider could not authenticate an organisation account")
	tenantUUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type Config struct {
	Kind          string `json:"kind"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret,omitempty"`
	GoogleAdmin   bool   `json:"google_admin,omitempty"`
	EntraGraph    bool   `json:"entra_graph,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Authorization string `json:"authorization_endpoint,omitempty"`
	Token         string `json:"token_endpoint,omitempty"`
	JWKS          string `json:"jwks_uri,omitempty"`
}

// GoogleAdministrator is an optional Directory API check of the signed-in user.
type GoogleAdministrator interface {
	IsAdministrator(ctx context.Context, accessToken, subject, email string) bool
}

// EntraDomains reports whether Graph supplied an authoritative list. Insufficient
// delegated permissions return available=false. Other failures are errors.
type EntraDomains interface {
	VerifiedDomains(ctx context.Context, accessToken, tenant string) (domains []string, available bool, err error)
}

type Provider struct {
	config Config
	http   *http.Client
	keys   *keyCache
	google GoogleAdministrator
	entra  EntraDomains
}

type Identity struct {
	Issuer   string
	Subject  string
	Tenant   string
	Domain   string
	Admin    bool
	Evidence []byte
}

func New(cfg Config, allowGeneric bool, google GoogleAdministrator, entra EntraDomains) (*Provider, error) {
	if cfg.ClientID == "" || len(cfg.ClientID) > 256 || strings.ContainsAny(cfg.ClientID, "\r\n") {
		return nil, errors.New("invalid OIDC client ID")
	}
	custom := cfg.Issuer != "" || cfg.Authorization != "" || cfg.Token != "" || cfg.JWKS != ""
	if (cfg.Kind != "google" && cfg.GoogleAdmin) || (cfg.Kind != "entra" && cfg.EntraGraph) {
		return nil, errors.New("invalid provider option")
	}
	switch cfg.Kind {
	case "google":
		cfg.Issuer = "https://accounts.google.com"
		cfg.Authorization = "https://accounts.google.com/o/oauth2/v2/auth"
		cfg.Token = "https://oauth2.googleapis.com/token"
		cfg.JWKS = "https://www.googleapis.com/oauth2/v3/certs"
	case "entra":
		cfg.Issuer = entraIssuer
		cfg.Authorization = "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
		cfg.Token = "https://login.microsoftonline.com/organizations/oauth2/v2.0/token"
		cfg.JWKS = "https://login.microsoftonline.com/organizations/discovery/v2.0/keys"
	case "generic":
		if !allowGeneric {
			return nil, errors.New("generic OIDC is only enabled for loopback tests")
		}
		for _, value := range []string{cfg.Issuer, cfg.Authorization, cfg.Token, cfg.JWKS} {
			u, err := url.Parse(value)
			if err != nil || !loopbackURL(u) || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
				return nil, errors.New("generic OIDC requires loopback URLs")
			}
		}
	default:
		return nil, errors.New("unsupported OIDC provider")
	}
	if cfg.Kind != "generic" && (custom || cfg.ClientSecret == "") {
		return nil, errors.New("built-in OIDC requires client credentials and pinned provider endpoints")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// These endpoints are fixed HTTPS services or a local test fixture.
	transport.Proxy = nil
	transport.MaxResponseHeaderBytes = 32 << 10
	client := &http.Client{
		Timeout:       8 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if google == nil && cfg.GoogleAdmin {
		google = directoryClient{client}
	}
	if entra == nil && cfg.Kind == "entra" {
		entra = graphClient{client}
	}
	return &Provider{config: cfg, http: client, keys: &keyCache{uri: cfg.JWKS, client: client}, google: google, entra: entra}, nil
}

func loopbackURL(u *url.URL) bool {
	addr, err := netip.ParseAddr(u.Hostname())
	return (u.Scheme == "http" || u.Scheme == "https") &&
		(u.Hostname() == "localhost" || (err == nil && addr.IsLoopback()))
}

func (p *Provider) AuthorizationURL(redirect, state, nonce, verifier string) string {
	challenge := sha256.Sum256([]byte(verifier))
	scope := "openid email"
	if p.config.Kind != "google" {
		scope += " profile" // Entra: preferred_username
	}
	if p.config.GoogleAdmin {
		scope += " " + googleScope
	}
	if p.config.EntraGraph {
		scope += " " + entraScope
	}
	q := url.Values{
		"client_id": {p.config.ClientID}, "response_type": {"code"}, "redirect_uri": {redirect},
		"scope": {scope}, "state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		"prompt": {"select_account"},
	}
	return p.config.Authorization + "?" + q.Encode()
}

func (p *Provider) Complete(ctx context.Context, redirect, code, nonce, verifier string) (Identity, error) {
	if code == "" || len(code) > 4096 || nonce == "" || verifier == "" {
		return Identity{}, ErrIdentity
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"code_verifier": {verifier}, "client_id": {p.config.ClientID},
	}
	if p.config.ClientSecret != "" {
		form.Set("client_secret", p.config.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, ErrIdentity
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tokens struct {
		IDToken string `json:"id_token"`
		Access  string `json:"access_token"`
		Type    string `json:"token_type"`
		Scope   string `json:"scope"`
	}
	if _, err = requestJSON(p.http, req, &tokens); err != nil {
		return Identity{}, ErrIdentity
	}
	fields, err := p.validate(ctx, tokens.IDToken, nonce, code, tokens.Access, time.Now().UTC())
	if err != nil {
		return Identity{}, ErrIdentity
	}
	access := tokens.Access
	if !strings.EqualFold(tokens.Type, "Bearer") || len(access) > 32<<10 || strings.ContainsAny(access, "\r\n") {
		access = ""
	}
	result, err := p.organisation(ctx, fields, access, tokens.Scope)
	if err != nil {
		return Identity{}, ErrIdentity
	}
	result.Evidence = []byte(tokens.IDToken)
	return result, nil
}

type claims map[string]jsontext.Value

func field[T any](m claims, name string) (value T) {
	if json.Unmarshal(m[name], &value) != nil {
		var zero T
		return zero
	}
	return value
}

func (p *Provider) organisation(ctx context.Context, c claims, access, scope string) (Identity, error) {
	result := Identity{Issuer: field[string](c, "iss"), Subject: field[string](c, "sub")}
	email := field[string](c, "email")
	switch p.config.Kind {
	case "google":
		result.Issuer = p.config.Issuer
		if !field[bool](c, "email_verified") || emailDomain(email) == "" {
			return Identity{}, ErrIdentity
		}
		result.Domain = normalDomain(field[string](c, "hd"))
		result.Tenant = result.Domain
		if result.Domain != "" && p.google != nil && access != "" {
			result.Admin = p.google.IsAdministrator(ctx, access, result.Subject, email)
		}
	case "entra":
		result.Tenant = field[string](c, "tid")
		result.Subject = field[string](c, "oid")
		upn := field[string](c, "upn")
		idp := field[string](c, "idp")
		if !tenantUUID.MatchString(result.Subject) || strings.Contains(strings.ToLower(upn), "#ext#") ||
			attestedTrue(c, "acct") || (c["idp"] != nil && idp != result.Issuer &&
			idp != "https://sts.windows.net/"+result.Tenant+"/") {
			return Identity{}, ErrIdentity
		}
		if upn == "" {
			upn = field[string](c, "preferred_username")
		}
		result.Domain = emailDomain(upn)
		if result.Domain == "" || strings.Contains(strings.ToLower(upn), "#ext#") {
			return Identity{}, ErrIdentity
		}
		// EDOV attests the email domain. Bind that domain to the UPN before use.
		verified := attestedTrue(c, "xms_edov") && emailDomain(email) == result.Domain
		if access != "" && p.entra != nil && (p.config.EntraGraph || graphScope(scope)) {
			domains, available, err := p.entra.VerifiedDomains(ctx, access, result.Tenant)
			if err != nil {
				return Identity{}, ErrIdentity
			}
			if available {
				verified = slices.ContainsFunc(domains, func(domain string) bool {
					return normalDomain(domain) == result.Domain
				})
			}
		}
		if !verified {
			return Identity{}, ErrIdentity
		}
		roles := field[[]string](c, "wids")
		result.Admin = slices.Contains(roles, globalAdmin) || slices.Contains(roles, securityAdmin)
	case "generic":
		result.Tenant = field[string](c, "tenant")
		result.Domain = normalDomain(field[string](c, "domain"))
		result.Admin = field[bool](c, "admin")
		if !field[bool](c, "email_verified") || emailDomain(email) != result.Domain {
			return Identity{}, ErrIdentity
		}
	}
	if result.Tenant == "" || len(result.Tenant) > 255 || result.Domain == "" {
		return Identity{}, ErrIdentity
	}
	return result, nil
}

func attestedTrue(c claims, name string) bool {
	// Entra deployments use Boolean, string and integer spellings.
	value := field[string](c, name)
	return field[bool](c, name) || value == "true" || value == "1" || field[int](c, name) == 1
}

func graphScope(scope string) bool {
	for _, s := range strings.Fields(scope) {
		s = strings.TrimPrefix(s, "https://graph.microsoft.com/")
		if s == "User.Read" || s == "Organization.Read.All" || s == "Directory.Read.All" ||
			s == "Organization.ReadWrite.All" || s == "Directory.ReadWrite.All" {
			return true
		}
	}
	return false
}

func emailDomain(email string) string {
	user, host, found := strings.Cut(email, "@")
	if !found || user == "" || strings.ContainsAny(user, " \t\r\n") {
		return ""
	}
	return normalDomain(host)
}

func normalDomain(domain string) string {
	domains, err := grant.NormalizeDomains([]string{domain})
	if err != nil || len(domains) != 1 {
		return ""
	}
	domain = domains[0]
	if !strings.Contains(domain, ".") {
		return ""
	}
	for _, consumer := range []string{"gmail.com", "googlemail.com", "live.com", "msn.com", "outlook.com",
		"hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de", "hotmail.it", "outlook.fr", "outlook.de", "passport.com"} {
		if domain == consumer || strings.HasSuffix(domain, "."+consumer) {
			return ""
		}
	}
	return domain
}

func requestJSON(client *http.Client, req *http.Request, dst any) (int, error) {
	res, err := client.Do(req)
	if err != nil {
		return 0, ErrIdentity
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, ErrIdentity
	}
	const maxResponse = 512 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse || json.Unmarshal(raw, dst) != nil {
		return res.StatusCode, ErrIdentity
	}
	return res.StatusCode, nil
}
