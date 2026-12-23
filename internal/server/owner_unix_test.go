//go:build unix

package server

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type ownedFile struct {
	fs.FileInfo
	sys any
}

func (f ownedFile) Sys() any { return f.sys }

func TestTrustedOwner(t *testing.T) {
	self := uint32(os.Geteuid())
	for _, test := range []struct {
		name string
		sys  any
		want bool
	}{
		{"root", &syscall.Stat_t{Uid: 0}, true},
		{"the running user", &syscall.Stat_t{Uid: self}, true},
		{"another user", &syscall.Stat_t{Uid: self + 1}, false},
		{"unknown", nil, false},
	} {
		if got := trustedOwner(ownedFile{sys: test.sys}); got != test.want {
			t.Errorf("%s: %t, want %t", test.name, got, test.want)
		}
	}
}

// The folders where the group may read a secret take no file of another user,
// who could replace the secret.
func TestSecretFolderRefusesAnotherOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file away")
	}
	for _, folder := range []string{"CREDENTIALS_DIRECTORY", "secret_files_dir"} {
		for _, mode := range []os.FileMode{0o400, 0o440, 0o640} {
			clearEnvironment(t)
			dir := t.TempDir()
			// Container platforms mount secrets in a folder like this.
			if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "log.key")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			var cfg Config
			if folder == "secret_files_dir" {
				cfg.SecretFilesDir = dir
			} else {
				t.Setenv(folder, dir)
			}
			if _, err := cfg.readSecret("log_key_file", path, 512); err != nil {
				t.Errorf("%s, mode %o, own file: %v", folder, mode, err)
			}
			if err := os.Chown(path, 12345, 12345); err != nil {
				t.Fatal(err)
			}
			if _, err := cfg.readSecret("log_key_file", path, 512); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
				t.Errorf("%s, mode %o, file of another user: %v", folder, mode, err)
			}
		}
	}
}
