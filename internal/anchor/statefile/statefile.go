// Package statefile reads bounded local records and atomically replaces them.
package statefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Read accepts only regular files and never reads past limit+1 bytes.
func Read(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	bad := errors.New("could not read bounded state file")
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, bad
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, bad
	}
	return data, nil
}

// Replace writes a 0600 file, syncs it, then renames it from the same directory.
// Readers see a whole prior or new record. The directory is synced on Unix.
func Replace(path string, data []byte) error {
	dir := filepath.Dir(path)
	bad := errors.New("could not replace state file")
	file, err := os.CreateTemp(dir, ".scopex-state-*")
	if err != nil {
		return bad
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return bad
	}
	if err := file.Sync(); err != nil {
		return bad
	}
	if err := file.Close(); err != nil {
		return bad
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return bad
	}
	if syncDir(dir) != nil {
		return bad
	}
	return nil
}

// Create writes and syncs a new 0600 file. It never replaces an existing one.
func Create(path string, data []byte) error {
	bad := errors.New("could not create state file")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return bad
	}
	_, writeErr := file.Write(data)
	if errors.Join(writeErr, file.Sync(), file.Close()) != nil {
		_ = os.Remove(path)
		return bad
	}
	if syncDir(filepath.Dir(path)) != nil {
		return bad
	}
	return nil
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
