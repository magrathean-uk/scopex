//go:build unix

package logsign_test

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/logsign/logtest"
	"github.com/magrathean-uk/scopex/internal/store"
)

func TestHighWaterOwner(t *testing.T) {
	l := logtest.New(t)
	hw := logsign.HighWaterFor(l.Path)
	cp := l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"))
	if os.Geteuid() != 0 {
		// The record of another user, as far as this one can tell.
		if err := os.WriteFile(hw.Path, nil, 0); err != nil {
			t.Fatal(err)
		}
		for name, err := range map[string]error{
			"check":  l.Store.View(t.Context(), func(r store.Reader) error { return hw.Check(r, logtest.Origin) }),
			"record": hw.Record(cp.Head),
		} {
			if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), hw.Path) || strings.Contains(err.Error(), "remove it") {
				t.Errorf("%s: %v", name, err)
			}
		}
		return
	}
	// Root writes for the owner of the database, also over a record of its own.
	const other = 65534
	if err := hw.Record(cp.Head); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(l.Path, other, other); err != nil {
		t.Fatal(err)
	}
	cp = l.Append(t, logtest.Time, logtest.Register("second", "second.test"))
	if err := hw.Record(cp.Head); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(hw.Path)
	if err != nil {
		t.Fatal(err)
	}
	if uid := info.Sys().(*syscall.Stat_t).Uid; uid != other {
		t.Errorf("the record belongs to user %d, the database to %d", uid, other)
	}
}
