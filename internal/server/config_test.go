package server

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	for _, entry := range os.Environ() {
		if name, value, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "SCOPEXD_") {
			t.Setenv(name, value) // restores the variable after the test
			os.Unsetenv(name)
		}
	}
	const file = `{"listen":"127.0.0.1:9000","log_origin":"from-file","ip_per_minute":7,
		"providers":{"google":{"kind":"google","client_id":"g"},"entra":{"kind":"entra","client_id":"e"}}}`
	for _, test := range []struct {
		name, file        string
		env               map[string]string
		listen, logOrigin string
		perMinute         int
		providers         []string
		invalid           bool
	}{
		{name: "defaults", listen: "127.0.0.1:8080", logOrigin: "scopex", perMinute: 120},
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
		})
	}
}
