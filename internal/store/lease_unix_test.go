//go:build unix

package store

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLeaseBelongsToTheOwnerOfTheDatabase(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can make a file for another user")
	}
	const other = 65534
	path := filepath.Join(t.TempDir(), "log.sqlite")
	openTest(t, path, Create)
	if err := os.Chown(path, other, other); err != nil {
		t.Fatal(err)
	}
	release, err := Lease(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	info, err := os.Stat(path + ".scopexd-lease")
	if err != nil {
		t.Fatal(err)
	}
	if uid := info.Sys().(*syscall.Stat_t).Uid; uid != other {
		t.Errorf("the lease file belongs to user %d, the database to %d", uid, other)
	}
}
