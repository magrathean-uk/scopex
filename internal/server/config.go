package server

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
	// SecretFilesDir names the folder of a container secret store. Files in it may
	// be readable by their group, and be links that stay inside the folder.
	SecretFilesDir string `json:"secret_files_dir,omitempty"`
	// The two daily limits take their default when they are 0.
	GrantsPerOrgDay     int `json:"grants_per_org_day"`
	OrganisationsPerDay int `json:"organisations_per_day"`
	// AuditRetentionDays is 0 to keep audit records for ever.
	AuditRetentionDays int `json:"audit_retention_days"`
	// MinFreeBytes is the free space beside the database below which scopexd warns.
	MinFreeBytes int64 `json:"min_free_bytes"`
	// InitLog permits a new log. It is a flag of one start and never a lasting setting,
	// because a lost database must not be replaced by an empty log unnoticed.
	InitLog bool `json:"-"`
}

const (
	defaultGrantsPerOrgDay     = 500
	defaultOrganisationsPerDay = 100
	defaultMinFreeBytes        = 256 << 20
	maxConfigBytes             = 128 << 10
)

// LoadConfig reads the file, if any, and then the environment. Its errors name
// the setting and the reason, never a value.
func LoadConfig(path string) (Config, error) {
	cfg := Config{
		Listen: "127.0.0.1:8080", Database: "scopexd.sqlite", LogOrigin: "scopex",
		IPPerMinute: 120, AccountPerMinute: 60, MaxRequestBytes: 2 << 20,
		GrantsPerOrgDay: defaultGrantsPerOrgDay, OrganisationsPerDay: defaultOrganisationsPerDay,
		MinFreeBytes: defaultMinFreeBytes,
	}
	if path != "" {
		// The file cannot loosen the rule for itself, so only the variable counts here.
		secretDir := os.Getenv("SCOPEXD_SECRET_FILES_DIR")
		data, err := readSetting("configuration file", path, secretDir, maxConfigBytes, false)
		if err != nil {
			return Config{}, err
		}
		if err := decodeConfig(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("configuration file: %w", err)
		}
		for _, provider := range cfg.Providers {
			if provider.ClientSecret != "" {
				if _, err := readSetting("configuration file with client secrets", path, secretDir, maxConfigBytes, true); err != nil {
					return Config{}, err
				}
				break
			}
		}
	}
	for name, dst := range map[string]*string{
		"LISTEN": &cfg.Listen, "PUBLIC_ORIGIN": &cfg.PublicOrigin, "RP_ID": &cfg.RPID,
		"DATABASE": &cfg.Database, "LOG_ORIGIN": &cfg.LogOrigin, "LOG_KEY_FILE": &cfg.LogKeyFile,
		"LOGIN_KEY_FILE": &cfg.LoginKeyFile, "SECRET_FILES_DIR": &cfg.SecretFilesDir,
	} {
		if value, exists := os.LookupEnv("SCOPEXD_" + name); exists {
			*dst = value
		}
	}
	for name, dst := range map[string]*int{
		"IP_PER_MINUTE": &cfg.IPPerMinute, "ACCOUNT_PER_MINUTE": &cfg.AccountPerMinute,
		"GRANTS_PER_ORG_DAY": &cfg.GrantsPerOrgDay, "ORGANISATIONS_PER_DAY": &cfg.OrganisationsPerDay,
		"AUDIT_RETENTION_DAYS": &cfg.AuditRetentionDays,
	} {
		if value, exists := os.LookupEnv("SCOPEXD_" + name); exists {
			number, err := strconv.Atoi(value)
			if err != nil {
				return Config{}, fmt.Errorf("SCOPEXD_%s must be a whole number", name)
			}
			*dst = number
		}
	}
	for name, dst := range map[string]*int64{
		"MAX_REQUEST_BYTES": &cfg.MaxRequestBytes, "MIN_FREE_BYTES": &cfg.MinFreeBytes,
	} {
		if value, exists := os.LookupEnv("SCOPEXD_" + name); exists {
			number, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return Config{}, fmt.Errorf("SCOPEXD_%s must be a whole number", name)
			}
			*dst = number
		}
	}
	if value, exists := os.LookupEnv("SCOPEXD_ALLOW_TEST_OIDC"); exists {
		flag, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, errors.New("SCOPEXD_ALLOW_TEST_OIDC must be true or false")
		}
		cfg.AllowTestOIDC = flag
	}
	if value, exists := os.LookupEnv("SCOPEXD_TRUSTED_PROXIES"); exists {
		cfg.TrustedProxies = strings.FieldsFunc(value, func(r rune) bool { return r == ',' })
	}
	if value, exists := os.LookupEnv("SCOPEXD_PROVIDERS"); exists {
		// A fresh map, so that the variable replaces the file's providers.
		providers := make(map[string]oidc.Config)
		if value != "" {
			if err := decodeConfig([]byte(value), &providers); err != nil {
				return Config{}, fmt.Errorf("SCOPEXD_PROVIDERS: %w", err)
			}
		}
		cfg.Providers = providers
	}
	cfg.Providers = mergeProviderEnv(cfg.Providers)
	return cfg, nil
}

// decodeConfig decodes strictly. canon says nothing about the place of a
// mistake, so a second pass finds it and reports names, never values.
func decodeConfig(data []byte, dst any) error {
	if canon.Decode(data, dst) == nil {
		return nil
	}
	err := json.Unmarshal(data, dst, json.RejectUnknownMembers(true))
	setting := func(at jsontext.Pointer) string {
		if at == "" {
			return "the whole value"
		}
		return strings.ReplaceAll(string(at[1:]), "/", ".")
	}
	var syntax *jsontext.SyntacticError
	var schema *json.SemanticError
	switch {
	case errors.As(err, &syntax) && errors.Is(syntax.Err, jsontext.ErrDuplicateName):
		return fmt.Errorf("%s is given twice", setting(syntax.JSONPointer))
	case errors.As(err, &syntax):
		offset := min(max(syntax.ByteOffset, 0), int64(len(data)))
		return fmt.Errorf("invalid JSON in line %d", 1+bytes.Count(data[:offset], []byte{'\n'}))
	case errors.As(err, &schema) && errors.Is(schema.Err, json.ErrUnknownName):
		return fmt.Errorf("%s is not a known setting", setting(schema.JSONPointer))
	case errors.As(err, &schema):
		return fmt.Errorf("%s has a value of the wrong type", setting(schema.JSONPointer))
	}
	return errors.New("invalid JSON")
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

// validate fills in the defaults that depend on other settings and refuses an
// unusable or unsafe configuration.
func (c *Config) validate() ([]netip.Prefix, error) {
	host, port, err := net.SplitHostPort(c.Listen)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || (number == 0 && !c.AllowTestOIDC) {
		return nil, errors.New("listen must be an address with a port, for example 127.0.0.1:8080")
	}
	for _, required := range []struct{ name, value string }{
		{"database", c.Database}, {"log_origin", c.LogOrigin}, {"log_key_file", c.LogKeyFile}, {"public_origin", c.PublicOrigin},
	} {
		if required.value == "" {
			return nil, fmt.Errorf("%s is required", required.name)
		}
	}
	if c.SecretFilesDir != "" && (!filepath.IsAbs(c.SecretFilesDir) || filepath.Dir(c.SecretFilesDir) == filepath.Clean(c.SecretFilesDir)) {
		return nil, errors.New("secret_files_dir must be the absolute path of the folder that holds the secret files")
	}
	if c.GrantsPerOrgDay == 0 {
		c.GrantsPerOrgDay = defaultGrantsPerOrgDay
	}
	if c.OrganisationsPerDay == 0 {
		c.OrganisationsPerDay = defaultOrganisationsPerDay
	}
	for _, limit := range []struct {
		name             string
		value, low, high int64
	}{
		{"ip_per_minute", int64(c.IPPerMinute), 1, 100000},
		{"account_per_minute", int64(c.AccountPerMinute), 1, 100000},
		{"max_request_bytes", c.MaxRequestBytes, 1024, canon.MaxJSONBytes},
		{"grants_per_org_day", int64(c.GrantsPerOrgDay), 1, 100000},
		{"organisations_per_day", int64(c.OrganisationsPerDay), 1, 100000},
		{"audit_retention_days", int64(c.AuditRetentionDays), 0, 36500},
		{"min_free_bytes", c.MinFreeBytes, 0, 1 << 50},
	} {
		if limit.value < limit.low || limit.value > limit.high {
			return nil, fmt.Errorf("%s must be between %d and %d", limit.name, limit.low, limit.high)
		}
	}
	origin, err := url.Parse(c.PublicOrigin)
	if err != nil || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		origin.Host != strings.ToLower(origin.Host) || origin.String() != c.PublicOrigin ||
		origin.Hostname() == "" || strings.HasSuffix(origin.Hostname(), ".") {
		return nil, errors.New("public_origin must be a lower-case origin without path or trailing slash, for example https://scopex.example.test")
	}
	if c.AllowTestOIDC && (!loopback(host) || !loopback(origin.Hostname()) || len(c.TrustedProxies) != 0) {
		return nil, errors.New("allow_test_oidc requires a loopback listen address, a loopback public_origin and no trusted_proxies")
	}
	if origin.Scheme != "https" && !(c.AllowTestOIDC && origin.Scheme == "http") {
		return nil, errors.New("public_origin must use HTTPS")
	}
	if port := origin.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || strconv.FormatUint(n, 10) != port || n == 0 ||
			(origin.Scheme == "http" && n == 80) || (origin.Scheme == "https" && n == 443) {
			return nil, errors.New("public_origin must give its port as browsers do, and leave out the default port")
		}
	}
	originHost := origin.Hostname()
	if c.RPID == "" {
		c.RPID = originHost
	}
	if c.RPID != originHost {
		return nil, errors.New("rp_id must be exactly the hostname of public_origin")
	}
	domains, err := grant.NormalizeDomains([]string{c.RPID})
	if (err != nil || domains[0] != c.RPID) && !(c.AllowTestOIDC && loopback(c.RPID)) {
		return nil, errors.New("rp_id must be a domain name, so public_origin cannot use an IP address")
	}
	if len(c.Providers) > 16 {
		return nil, errors.New("providers must hold at most 16 entries")
	}
	for name := range c.Providers {
		if !grant.ValidID(name) || len(name) > 32 {
			return nil, errors.New("providers: each name must be a plain identifier of at most 32 characters, for example google")
		}
	}
	prefixes := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for i, value := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("trusted_proxies: entry %d must be an address range such as 127.0.0.1/32 and not cover every address", i+1)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

// Warnings lists what a valid configuration leaves out and an operator may
// believe to be in place. The texts hold no value except provider names.
func (c *Config) Warnings() []string {
	var warnings []string
	for _, name := range slices.Sorted(maps.Keys(c.Providers)) {
		if provider := c.Providers[name]; provider.Kind == "google" && !provider.GoogleAdmin {
			warnings = append(warnings, "provider "+name+" has google_admin off: no account counts as an administrator, "+
				"so its organisations cannot require two signers or revoke a colleague's key")
		}
	}
	if len(c.TrustedProxies) == 0 && !c.AllowTestOIDC {
		warnings = append(warnings, "trusted_proxies is empty: behind a proxy all clients share one rate limit")
	}
	if c.Anchoring == nil || len(c.Anchoring.Witnesses) == 0 {
		warnings = append(warnings, "no witness is configured: checkpoints get no cosignatures, and only monitors can notice a rewritten log")
	}
	if c.Anchoring == nil || len(c.Anchoring.Calendars) == 0 {
		warnings = append(warnings, "no calendar is configured: checkpoints get no Bitcoin timestamps")
	}
	return warnings
}

func loopback(host string) bool {
	address, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && address.IsLoopback())
}

// readSecret reads the private file that a setting names.
func (c *Config) readSecret(setting, path string, limit int64) ([]byte, error) {
	return readSetting(setting, path, c.SecretFilesDir, limit, true)
}

// readSetting reads a configured file. A private file must be closed to every
// user but its owner. Two places may also let the group read it, because there
// the service that supplies the secret decides who is in the group: the folder
// in $CREDENTIALS_DIRECTORY, where systemd grants access with an ACL that shows
// up as mode 0440, and the folder in secret_files_dir. The file must then
// belong to root or to the user scopexd runs as, because any other owner could
// replace the secret.
func readSetting(setting, path, secretDir string, limit int64, private bool) ([]byte, error) {
	f, groupMayRead, err := openSetting(path, secretDir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", setting, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", setting, errNotRegular)
	}
	if private && runtime.GOOS != "windows" {
		mode := info.Mode().Perm()
		if groupMayRead && mode&0o037 != 0 {
			return nil, fmt.Errorf("%s: the file is open to all users or its group can change it; use mode 0400 or 0440", setting)
		}
		if groupMayRead && !trustedOwner(info) {
			return nil, fmt.Errorf("%s: the file belongs to another user; it must belong to root or to the user scopexd runs as", setting)
		}
		if !groupMayRead && mode&0o077 != 0 {
			return nil, fmt.Errorf("%s: the file is open to other users or its group; use mode 0400, "+
				"or name the folder of a container secret store in secret_files_dir", setting)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: the file could not be read", setting)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: the file is larger than %d bytes", setting, limit)
	}
	return data, nil
}

var errNotRegular = errors.New("the path is not a regular file")

// openSetting also reports whether the file lies in a folder where its group
// may read it. Links are followed only inside secretDir.
func openSetting(path, secretDir string) (*os.File, bool, error) {
	if name, ok := within(secretDir, path); ok {
		root, err := os.OpenRoot(secretDir)
		if err != nil {
			return nil, false, errors.New("the folder in secret_files_dir could not be opened")
		}
		defer root.Close()
		// Stat first, because opening a pipe would wait for a writer.
		info, err := root.Stat(name)
		if err != nil {
			return nil, false, openFailure(err, "the path leads out of secret_files_dir or could not be opened")
		}
		if !info.Mode().IsRegular() {
			return nil, false, errNotRegular
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, false, openFailure(err, "the path leads out of secret_files_dir or could not be opened")
		}
		return f, true, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, false, openFailure(err, "the file could not be opened")
	}
	if info.Mode().Type() == fs.ModeSymlink {
		return nil, false, errors.New("the path is a symbolic link; name the file itself, or its folder in secret_files_dir")
	}
	if !info.Mode().IsRegular() {
		return nil, false, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, openFailure(err, "the file could not be opened")
	}
	_, credential := within(os.Getenv("CREDENTIALS_DIRECTORY"), path)
	return f, credential, nil
}

// openFailure leaves the path out, because errors name the setting only.
func openFailure(err error, otherwise string) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("the file does not exist")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("scopexd has no permission to open the file or its folder")
	}
	return errors.New(otherwise)
}

// within returns path relative to dir if it names something below it.
func within(dir, path string) (string, bool) {
	if !filepath.IsAbs(dir) {
		return "", false
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	name, err := filepath.Rel(dir, path)
	return name, err == nil && name != "." && filepath.IsLocal(name)
}
