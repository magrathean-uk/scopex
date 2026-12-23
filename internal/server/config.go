package server

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/oidc"
)

type Config struct {
	Listen           string                 `json:"listen"`
	PublicOrigin     string                 `json:"public_origin"`
	RPID             string                 `json:"rp_id"`
	Database         string                 `json:"database"`
	LogOrigin        string                 `json:"log_origin"`
	LogKeyFile       string                 `json:"log_key_file"`
	LoginKeyFile     string                 `json:"login_key_file,omitempty"`
	TrustedProxies   []string               `json:"trusted_proxies"`
	IPPerMinute      int                    `json:"ip_per_minute"`
	AccountPerMinute int                    `json:"account_per_minute"`
	MaxRequestBytes  int64                  `json:"max_request_bytes"`
	AllowTestOIDC    bool                   `json:"allow_test_oidc"`
	Providers        map[string]oidc.Config `json:"providers"`
	Anchoring        *AnchoringConfig       `json:"anchoring,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	cfg := Config{
		Listen: "127.0.0.1:8080", Database: "scopexd.sqlite", LogOrigin: "scopex",
		IPPerMinute: 120, AccountPerMinute: 60, MaxRequestBytes: 2 << 20,
	}
	if path != "" {
		data, err := readFile(path, 128<<10, false)
		if err != nil || canon.Decode(data, &cfg) != nil {
			return Config{}, errors.New("invalid configuration file")
		}
		for _, provider := range cfg.Providers {
			if provider.ClientSecret != "" {
				if _, err := readFile(path, 128<<10, true); err != nil {
					return Config{}, errors.New("configuration containing client secrets must be private")
				}
				break
			}
		}
	}
	for name, dst := range map[string]*string{
		"LISTEN": &cfg.Listen, "PUBLIC_ORIGIN": &cfg.PublicOrigin, "RP_ID": &cfg.RPID,
		"DATABASE": &cfg.Database, "LOG_ORIGIN": &cfg.LogOrigin, "LOG_KEY_FILE": &cfg.LogKeyFile,
		"LOGIN_KEY_FILE": &cfg.LoginKeyFile,
	} {
		if value, exists := os.LookupEnv("SCOPEXD_" + name); exists {
			*dst = value
		}
	}
	for name, dst := range map[string]*int{
		"IP_PER_MINUTE": &cfg.IPPerMinute, "ACCOUNT_PER_MINUTE": &cfg.AccountPerMinute,
	} {
		if value, exists := os.LookupEnv("SCOPEXD_" + name); exists {
			number, err := strconv.Atoi(value)
			if err != nil {
				return Config{}, errors.New("invalid rate limit environment value")
			}
			*dst = number
		}
	}
	if value, exists := os.LookupEnv("SCOPEXD_MAX_REQUEST_BYTES"); exists {
		bytes, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return Config{}, errors.New("invalid request size environment value")
		}
		cfg.MaxRequestBytes = bytes
	}
	if value, exists := os.LookupEnv("SCOPEXD_ALLOW_TEST_OIDC"); exists {
		flag, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, errors.New("invalid test OIDC environment value")
		}
		cfg.AllowTestOIDC = flag
	}
	if value, exists := os.LookupEnv("SCOPEXD_TRUSTED_PROXIES"); exists {
		cfg.TrustedProxies = strings.FieldsFunc(value, func(r rune) bool { return r == ',' })
	}
	if value, exists := os.LookupEnv("SCOPEXD_PROVIDERS"); exists {
		// Decoding into the file's map would merge with it instead of replacing it.
		var providers map[string]oidc.Config
		if value != "" && canon.Decode([]byte(value), &providers) != nil {
			return Config{}, errors.New("invalid providers environment value")
		}
		cfg.Providers = providers
	}
	cfg.Providers = mergeProviderEnv(cfg.Providers)
	return cfg, nil
}

func mergeProviderEnv(providers map[string]oidc.Config) map[string]oidc.Config {
	if providers == nil {
		providers = make(map[string]oidc.Config)
	}
	for _, kind := range []string{"google", "entra"} {
		cfg := providers[kind]
		changed := false
		for suffix, dst := range map[string]*string{"CLIENT_ID": &cfg.ClientID, "CLIENT_SECRET": &cfg.ClientSecret} {
			if value, exists := os.LookupEnv("SCOPEXD_" + strings.ToUpper(kind) + "_" + suffix); exists {
				*dst = value
				changed = true
			}
		}
		if changed {
			cfg.Kind = kind
			providers[kind] = cfg
		}
	}
	return providers
}

func (c *Config) validate() ([]netip.Prefix, error) {
	bad := errors.New("invalid server configuration")
	host, port, err := net.SplitHostPort(c.Listen)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || (number == 0 && !c.AllowTestOIDC) ||
		c.Database == "" || c.LogOrigin == "" || c.LogKeyFile == "" ||
		c.IPPerMinute < 1 || c.IPPerMinute > 100000 || c.AccountPerMinute < 1 || c.AccountPerMinute > 100000 ||
		c.MaxRequestBytes < 1024 || c.MaxRequestBytes > canon.MaxJSONBytes || len(c.Providers) > 16 {
		return nil, bad
	}
	origin, err := url.Parse(c.PublicOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		origin.Host != strings.ToLower(origin.Host) || origin.String() != c.PublicOrigin ||
		origin.Hostname() == "" || strings.HasSuffix(origin.Hostname(), ".") {
		return nil, bad
	}
	if c.AllowTestOIDC && (!loopback(host) || !loopback(origin.Hostname()) || len(c.TrustedProxies) != 0) {
		return nil, errors.New("test OIDC requires loopback listen and origin without trusted proxies")
	}
	if origin.Scheme != "https" && !(c.AllowTestOIDC && origin.Scheme == "http") {
		return nil, errors.New("public origin must use HTTPS")
	}
	if port := origin.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || strconv.FormatUint(n, 10) != port || n == 0 ||
			(origin.Scheme == "http" && n == 80) || (origin.Scheme == "https" && n == 443) {
			return nil, errors.New("public origin must use its canonical browser port")
		}
	}
	originHost := origin.Hostname()
	if c.RPID == "" {
		c.RPID = originHost
	}
	if c.RPID != originHost {
		return nil, errors.New("WebAuthn RP ID must be the exact public origin hostname")
	}
	domains, err := grant.NormalizeDomains([]string{c.RPID})
	if (err != nil || domains[0] != c.RPID) && !(c.AllowTestOIDC && loopback(c.RPID)) {
		return nil, errors.New("invalid WebAuthn RP ID")
	}
	for name := range c.Providers {
		if !grant.ValidID(name) || len(name) > 32 {
			return nil, errors.New("invalid OIDC provider name")
		}
	}
	prefixes := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, value := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, errors.New("invalid trusted proxy address range")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func loopback(host string) bool {
	address, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && address.IsLoopback())
}

func readFile(path string, limit int64, private bool) ([]byte, error) {
	bad := errors.New("could not read configured file")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, bad
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		(private && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, bad
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > int(limit) {
		return nil, bad
	}
	return data, nil
}
