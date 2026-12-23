package statefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestErrorsNameFileAndCause(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "state.json")
	if err := Create(file, []byte("12345")); err != nil {
		t.Fatal(err)
	}
	read := func(path string, limit int64) error {
		_, err := Read(path, limit)
		return err
	}
	absent := filepath.Join(dir, "absent")
	for _, test := range []struct {
		name, path string
		err, want  error
	}{
		{"read a missing file", absent, read(absent, 9), fs.ErrNotExist},
		{"read a file that is too large", file, read(file, 4), ErrTooLarge},
		{"create over an existing file", file, Create(file, nil), fs.ErrExist},
		{"replace in a missing folder", filepath.Join(absent, "x"), Replace(filepath.Join(absent, "x"), nil), fs.ErrNotExist},
	} {
		if !errors.Is(test.err, test.want) || strings.Count(test.err.Error(), test.path) != 1 {
			t.Errorf("%s: %v", test.name, test.err)
		}
	}
	if err := read(dir, 1<<20); err == nil || !strings.Contains(err.Error(), dir+": not a regular file") {
		t.Errorf("read a folder: %v", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "12345" {
		t.Errorf("a refused write changed the file: %q %v", data, err)
	}
}
