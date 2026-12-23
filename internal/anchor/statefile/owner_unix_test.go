//go:build unix

package statefile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReplaceKeepsTheOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can write a file for another user")
	}
	const other = 65534
	dir := t.TempDir()
	owned := filepath.Join(dir, "owned")
	if err := os.WriteFile(owned, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(owned, other, other); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, "fresh")
	for _, test := range []struct {
		name, path string
		err        error
		want       uint32
	}{
		{"file that was there", owned, Replace(owned, []byte("1")), other},
		{"new file beside one of the owner", filepath.Join(dir, "beside"), ReplaceLike(filepath.Join(dir, "beside"), []byte("1"), owned), other},
		{"new file", fresh, Replace(fresh, []byte("1")), 0},
	} {
		if test.err != nil {
			t.Fatal(test.err)
		}
		info, err := os.Stat(test.path)
		if err != nil {
			t.Fatal(err)
		}
		if uid := info.Sys().(*syscall.Stat_t).Uid; uid != test.want || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: owner %d, mode %v, want owner %d", test.name, uid, info.Mode(), test.want)
		}
	}
}
