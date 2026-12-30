package server

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/oidc"
)

// clearEnvironment keeps the settings of the caller's shell out of a test.
func clearEnvironment(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		if name, value, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "SCOPEXD_") || name == "CREDENTIALS_DIRECTORY" {
			t.Setenv(name, value) // restores the variable after the test
			os.Unsetenv(name)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	clearEnvironment(t)
	const file = `{"listen":"127.0.0.1:9000","log_origin":"from-file","ip_per_minute":7,
		"providers":{"google":{"kind":"google","client_id":"g"},"entra":{"kind":"entra","client_id":"e"}}}`
	for _, test := range []struct {
		name, file        string
		env               map[string]string
		listen, logOrigin string
		perMinute         int
		providers         []string
		invalid           bool
		more              func(Config) bool // Settings that only some rows are about.
	}{
		{name: "defaults", listen: "127.0.0.1:8080", logOrigin: "scopex", perMinute: 120,
			more: func(c Config) bool {
				return c.GrantsPerOrgDay == 500 && c.OrganisationsPerDay == 100 && c.AuditRetentionDays == 0 &&
					c.MinFreeBytes == 256<<20 && !c.InitLog
			}},
		{name: "limits from variables", env: map[string]string{
			"SCOPEXD_GRANTS_PER_ORG_DAY": "7", "SCOPEXD_ORGANISATIONS_PER_DAY": "8", "SCOPEXD_AUDIT_RETENTION_DAYS": "9",
			"SCOPEXD_MIN_FREE_BYTES": "10", "SCOPEXD_SECRET_FILES_DIR": "/run/secrets",
		}, listen: "127.0.0.1:8080", logOrigin: "scopex", perMinute: 120,
			more: func(c Config) bool {
				return c.GrantsPerOrgDay == 7 && c.OrganisationsPerDay == 8 && c.AuditRetentionDays == 9 &&
					c.MinFreeBytes == 10 && c.SecretFilesDir == "/run/secrets"
			}},
		{name: "file", file: file, listen: "127.0.0.1:9000", logOrigin: "from-file", perMinute: 7,
			providers: []string{"entra", "google"}},
		{name: "override", file: file, env: map[string]string{"SCOPEXD_LISTEN": "127.0.0.1:9001", "SCOPEXD_IP_PER_MINUTE": "8"},
			listen: "127.0.0.1:9001", logOrigin: "from-file", perMinute: 8, providers: []string{"entra", "google"}},
		{name: "provider removed", file: file, env: map[string]string{"SCOPEXD_PROVIDERS": `{"google":{"kind":"google","client_id":"new"}}`},
			listen: "127.0.0.1:9000", logOrigin: "from-file", perMinute: 7, providers: []string{"google"}},
		{name: "no providers", file: file, env: map[string]string{"SCOPEXD_PROVIDERS": `{}`},
			listen: "127.0.0.1:9000", logOrigin: "from-file", perMinute: 7},
		{name: "empty values", file: file, env: map[string]string{"SCOPEXD_PROVIDERS": "", "SCOPEXD_LOG_ORIGIN": ""},
			listen: "127.0.0.1:9000", perMinute: 7},
		{name: "invalid providers", file: file, env: map[string]string{"SCOPEXD_PROVIDERS": `[]`}, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.env {
				t.Setenv(name, value)
			}
			path := ""
			if test.file != "" {
				path = filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, []byte(test.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := LoadConfig(path)
			if (err != nil) != test.invalid {
				t.Fatalf("error %v, want an error: %t", err, test.invalid)
			}
			if test.invalid {
				return
			}
			providers := slices.Sorted(maps.Keys(cfg.Providers))
			if cfg.Listen != test.listen || cfg.LogOrigin != test.logOrigin || cfg.IPPerMinute != test.perMinute ||
				!slices.Equal(providers, test.providers) {
				t.Fatalf("listen %q, log origin %q, limit %d, providers %v", cfg.Listen, cfg.LogOrigin, cfg.IPPerMinute, providers)
			}
			if test.name == "provider removed" && cfg.Providers["google"].ClientID != "new" {
				t.Fatal("the variable did not replace the provider")
			}
			if test.more != nil && !test.more(cfg) {
				t.Fatalf("unexpected settings: %+v", cfg)
			}
		})
	}
}

// The shipped example must start once the documented variables add its secrets.
func TestExampleConfig(t *testing.T) {
	clearEnvironment(t)
	t.Setenv("SCOPEXD_GOOGLE_CLIENT_SECRET", "synthetic")
	t.Setenv("SCOPEXD_ENTRA_CLIENT_SECRET", "synthetic")
	cfg, err := LoadConfig(filepath.Join("..", "..", "deploy", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxies, err := cfg.validate()
	if err != nil {
		t.Fatal(err)
	}
	if len(proxies) != 1 || len(cfg.Providers) != 2 {
		t.Fatalf("%d proxy ranges and %d providers", len(proxies), len(cfg.Providers))
	}
	for name, provider := range cfg.Providers {
		if _, err := oidc.New(provider, false, nil, nil); err != nil {
			t.Errorf("provider %s: %v", name, err)
		}
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "google_admin") {
			t.Errorf("the example runs without administrators: %s", warning)
		}
	}
}

func TestConfigErrorsNameTheSetting(t *testing.T) {
	clearEnvironment(t)
	const secret = "synthetic-secret-value"
	for _, test := range []struct{ name, file, want string }{
		{"unknown setting", `{"listn":"` + secret + `"}`, "listn is not a known setting"},
		{"unknown provider setting", `{"providers":{"google":{"secret":"` + secret + `"}}}`, "providers.google.secret is not a known setting"},
		{"wrong type", `{"ip_per_minute":"` + secret + `"}`, "ip_per_minute has a value of the wrong type"},
		{"given twice", `{"listen":"a","listen":"` + secret + `"}`, "listen is given twice"},
		{"syntax", "{\n\"listen\": " + secret + "}", "line 2"},
		{"cut off", `{"listen":"` + secret, "invalid JSON"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(test.file), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), secret) {
				t.Fatalf("%v, want %q and no value", err, test.want)
			}
		})
	}
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing file: %v", err)
	}
	t.Setenv("SCOPEXD_IP_PER_MINUTE", secret)
	if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "SCOPEXD_IP_PER_MINUTE") || strings.Contains(err.Error(), secret) {
		t.Fatalf("invalid number: %v", err)
	}
}

func TestRefusedConfigurations(t *testing.T) {
	usable := func() Config {
		return Config{
			Listen: "127.0.0.1:8080", PublicOrigin: "https://scopex.example.test", Database: "scopexd.sqlite",
			LogOrigin: "scopex.example.test", LogKeyFile: "log.key", IPPerMinute: 120, AccountPerMinute: 60, MaxRequestBytes: 2 << 20,
		}
	}
	cfg := usable()
	if _, err := cfg.validate(); err != nil {
		t.Fatalf("the starting point must be usable: %v", err)
	}
	if cfg.RPID != "scopex.example.test" || cfg.GrantsPerOrgDay != 500 || cfg.OrganisationsPerDay != 100 {
		t.Fatalf("defaults were not filled in: %+v", cfg)
	}
	for _, test := range []struct {
		name, setting string
		change        func(*Config)
	}{
		{"listen without port", "listen", func(c *Config) { c.Listen = "127.0.0.1" }},
		{"random port", "listen", func(c *Config) { c.Listen = "127.0.0.1:0" }},
		{"no database", "database", func(c *Config) { c.Database = "" }},
		{"no log origin", "log_origin", func(c *Config) { c.LogOrigin = "" }},
		{"no log key", "log_key_file", func(c *Config) { c.LogKeyFile = "" }},
		{"no public origin", "public_origin", func(c *Config) { c.PublicOrigin = "" }},
		{"plain HTTP", "public_origin", func(c *Config) { c.PublicOrigin = "http://scopex.example.test" }},
		{"origin with path", "public_origin", func(c *Config) { c.PublicOrigin += "/" }},
		{"origin with default port", "public_origin", func(c *Config) { c.PublicOrigin += ":443" }},
		{"other passkey domain", "rp_id", func(c *Config) { c.RPID = "example.test" }},
		{"address as origin", "rp_id", func(c *Config) { c.PublicOrigin = "https://192.0.2.1" }},
		{"no client limit", "ip_per_minute", func(c *Config) { c.IPPerMinute = 0 }},
		{"no account limit", "account_per_minute", func(c *Config) { c.AccountPerMinute = 0 }},
		{"request size", "max_request_bytes", func(c *Config) { c.MaxRequestBytes = 9 << 20 }},
		{"negative grant limit", "grants_per_org_day", func(c *Config) { c.GrantsPerOrgDay = -1 }},
		{"negative organisation limit", "organisations_per_day", func(c *Config) { c.OrganisationsPerDay = -1 }},
		{"negative retention", "audit_retention_days", func(c *Config) { c.AuditRetentionDays = -1 }},
		{"negative free space", "min_free_bytes", func(c *Config) { c.MinFreeBytes = -1 }},
		{"relative secret folder", "secret_files_dir", func(c *Config) { c.SecretFilesDir = "secrets" }},
		{"whole system as secret folder", "secret_files_dir", func(c *Config) { c.SecretFilesDir = "/" }},
		{"provider name", "providers", func(c *Config) { c.Providers = map[string]oidc.Config{"a/b": {}} }},
		{"proxy without range", "trusted_proxies", func(c *Config) { c.TrustedProxies = []string{"127.0.0.1"} }},
		{"every IPv4 address as proxy", "trusted_proxies", func(c *Config) { c.TrustedProxies = []string{"127.0.0.1/32", "0.0.0.0/0"} }},
		{"every IPv6 address as proxy", "trusted_proxies", func(c *Config) { c.TrustedProxies = []string{"::/0"} }},
		{"mapped proxy range", "trusted_proxies", func(c *Config) { c.TrustedProxies = []string{"::ffff:192.0.2.0/120"} }},
		{"test sign-in for a public origin", "allow_test_oidc", func(c *Config) { c.AllowTestOIDC = true }},
		{"test sign-in on a public address", "allow_test_oidc", func(c *Config) {
			c.AllowTestOIDC, c.PublicOrigin, c.Listen = true, "http://localhost", "0.0.0.0:8080"
		}},
		{"test sign-in behind a proxy", "allow_test_oidc", func(c *Config) {
			c.AllowTestOIDC, c.PublicOrigin, c.TrustedProxies = true, "http://localhost", []string{"127.0.0.1/32"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := usable()
			test.change(&cfg)
			if _, err := cfg.validate(); err == nil || !strings.HasPrefix(err.Error(), test.setting) {
				t.Fatalf("%v, want a refusal that names %s", err, test.setting)
			}
		})
	}
}

func TestConfigWarnings(t *testing.T) {
	for _, test := range []struct {
		name  string
		cfg   Config
		wants []string
	}{
		{"nothing set up", Config{Providers: map[string]oidc.Config{"google": {Kind: "google"}}},
			[]string{"google_admin", "trusted_proxies", "witness", "calendar"}},
		{"witness only", Config{TrustedProxies: []string{"127.0.0.1/32"}, Anchoring: &AnchoringConfig{Witnesses: []WitnessConfig{{}}}},
			[]string{"calendar"}},
		{"complete", Config{TrustedProxies: []string{"127.0.0.1/32"},
			Providers: map[string]oidc.Config{"google": {Kind: "google", GoogleAdmin: true}, "entra": {Kind: "entra"}},
			Anchoring: &AnchoringConfig{Witnesses: []WitnessConfig{{}}, Calendars: []string{"https://calendar.example.test"}}}, nil},
	} {
		got := test.cfg.Warnings()
		if len(got) != len(test.wants) {
			t.Errorf("%s: %q, want warnings about %q", test.name, got, test.wants)
			continue
		}
		for i, want := range test.wants {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: %q does not mention %s", test.name, got[i], want)
			}
		}
	}
}

func TestSecretFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such file modes")
	}
	const secret = "synthetic-key-text"
	for _, test := range []struct {
		name   string
		mode   os.FileMode
		link   string // the configured path is a link to this path
		folder string // the setting that names the file's folder
		want   string // part of the error, empty if the file is accepted
	}{
		{name: "owner only", mode: 0o400},
		{name: "group may read", mode: 0o440, want: "use mode 0400"},
		{name: "all may read", mode: 0o444, want: "use mode 0400"},
		{name: "link", mode: 0o400, link: "real", want: "symbolic link"},
		{name: "systemd credential with an ACL", mode: 0o440, folder: "CREDENTIALS_DIRECTORY"},
		{name: "systemd credential, all may read", mode: 0o444, folder: "CREDENTIALS_DIRECTORY", want: "open to all users"},
		{name: "systemd credential, group may write", mode: 0o460, folder: "CREDENTIALS_DIRECTORY", want: "group can change it"},
		{name: "systemd credential, link", mode: 0o400, link: "real", folder: "CREDENTIALS_DIRECTORY", want: "symbolic link"},
		{name: "secret store, group may read", mode: 0o440, folder: "secret_files_dir"},
		{name: "secret store, link inside", mode: 0o440, link: "real", folder: "secret_files_dir"},
		{name: "secret store, link outside", mode: 0o400, link: "../outside", folder: "secret_files_dir", want: "leads out of"},
		{name: "secret store, all may read", mode: 0o444, folder: "secret_files_dir", want: "open to all users"},
		{name: "secret store, group may write", mode: 0o620, folder: "secret_files_dir", want: "group can change it"},
	} {
		t.Run(test.name, func(t *testing.T) {
			clearEnvironment(t)
			base := t.TempDir()
			dir := filepath.Join(base, "secrets")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path, file := filepath.Join(dir, "log.key"), filepath.Join(dir, "log.key")
			if test.link != "" {
				file = filepath.Join(dir, test.link)
				if err := os.Symlink(test.link, path); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(file, []byte(secret), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(file, test.mode); err != nil { // not subject to the umask
				t.Fatal(err)
			}
			var cfg Config
			switch test.folder {
			case "CREDENTIALS_DIRECTORY":
				t.Setenv("CREDENTIALS_DIRECTORY", dir)
			case "secret_files_dir":
				cfg.SecretFilesDir = dir
			}
			data, err := cfg.readSecret("log_key_file", path, 512)
			if test.want == "" {
				if err != nil || string(data) != secret {
					t.Fatalf("%q, %v", data, err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), "log_key_file: ") || !strings.Contains(err.Error(), test.want) ||
				strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), base) {
				t.Fatalf("%v, want an error that names the setting and says %q", err, test.want)
			}
		})
	}
}

// The rule for a named folder must not reach a file beside it.
func TestSecretFolderDoesNotCoverOtherFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such file modes")
	}
	clearEnvironment(t)
	base := t.TempDir()
	dir, path := filepath.Join(base, "secrets"), filepath.Join(base, "secrets-old.key")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	cfg := Config{SecretFilesDir: dir}
	for _, name := range []string{path, filepath.Join(dir, "..", "secrets-old.key"), dir + "/../secrets-old.key"} {
		if _, err := cfg.readSecret("log_key_file", name, 512); err == nil {
			t.Errorf("a group-readable file outside the folder was accepted")
		}
	}
}

func TestConfigWithClientSecretsMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such file modes")
	}
	clearEnvironment(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"providers":{"google":{"kind":"google","client_id":"g","client_secret":"synthetic"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "client secrets") {
		t.Fatalf("a readable file with client secrets gave %v", err)
	}
}
