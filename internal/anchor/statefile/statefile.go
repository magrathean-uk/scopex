// Package statefile reads bounded local records and atomically replaces them.
// Its errors name the file and the cause. The path is the caller's own setting.
package statefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// ErrTooLarge means that a file exceeds the limit given to Read.
var ErrTooLarge = errors.New("the file is larger than its limit")

// failed names the path once: the errors of package os carry it as well.
func failed(action, path string, err error) error {
	var pathErr *os.PathError
	var linkErr *os.LinkError
	switch {
	case errors.As(err, &pathErr):
		err = pathErr.Err
	case errors.As(err, &linkErr):
		err = linkErr.Err
	}
	return fmt.Errorf("could not %s %s: %w", action, path, err)
}

// Read accepts only regular files and never reads past limit+1 bytes. A missing
// file is os.ErrNotExist.
func Read(path string, limit int64) ([]byte, error) {
	data, err := read(path, limit)
	if err != nil {
		return nil, failed("read", path, err)
	}
	return data, nil
}

func read(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > limit {
		return nil, ErrTooLarge
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Replace writes a 0600 file, syncs it, then renames it from the same directory.
// Readers see a whole prior or new record. The directory is synced on Unix, and a
// file that root replaces there keeps its owner.
func Replace(path string, data []byte) error { return ReplaceLike(path, data, path) }

// ReplaceLike is Replace for a record that belongs to another file: if root
// writes it, it gets the owner of that file.
func ReplaceLike(path string, data []byte, like string) error {
	if err := replace(path, data, like); err != nil {
		return failed("replace", path, err)
	}
	return nil
}

func replace(path string, data []byte, like string) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".scopex-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	GiveTo(file, like)
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// Create writes and syncs a new 0600 file. It never replaces an existing one.
func Create(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return failed("create", path, err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		_ = os.Remove(path)
		return failed("create", path, err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return failed("create", path, err)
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
