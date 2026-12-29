package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// replaceFolders gives each named folder below root exactly these files. It writes all of them to a staging folder
// first and only then swaps the folders by renaming. A failed swap or cancellation before the final swap
// completes restores the previous files.
func replaceFolders(ctx context.Context, root string, folders map[string]map[string][]byte) error {
	stage, err := os.MkdirTemp(root, ".gen-")
	if err != nil {
		return err
	}
	names := slices.Sorted(maps.Keys(folders))
	for _, name := range names {
		if err := writeFolder(filepath.Join(stage, "new", name), folders[name]); err != nil {
			return errors.Join(err, os.RemoveAll(stage))
		}
	}
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return undoSwaps(root, stage, names[:i], err)
		}
		if err := swap(root, stage, name); err != nil {
			return undoSwaps(root, stage, names[:i+1], err)
		}
	}
	if err := ctx.Err(); err != nil {
		return undoSwaps(root, stage, names, err)
	}
	return os.RemoveAll(stage)
}

func undoSwaps(root, stage string, names []string, cause error) error {
	var failures []error
	for _, name := range slices.Backward(names) {
		if err := putBack(root, stage, name); err != nil {
			failures = append(failures, fmt.Errorf("restore %s: %w", name, err))
		}
	}
	if err := errors.Join(failures...); err != nil {
		return fmt.Errorf("%w; some previous files are still in %s: %w", cause, stage, err)
	}
	return errors.Join(cause, os.RemoveAll(stage))
}

func writeFolder(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// swap moves the present folder, if there is one, into the staging folder and the new one into its place.
func swap(root, stage, name string) error {
	live, old := filepath.Join(root, name), filepath.Join(stage, "old", name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(live), 0o755), os.MkdirAll(filepath.Dir(old), 0o755)); err != nil {
		return err
	}
	if err := os.Rename(live, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Rename(filepath.Join(stage, "new", name), live)
}

// putBack undoes a swap, also one that stopped half way. A folder that did not exist before is removed again.
func putBack(root, stage, name string) error {
	live, old := filepath.Join(root, name), filepath.Join(stage, "old", name)
	if _, err := os.Lstat(old); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, err := os.Lstat(filepath.Join(stage, "new", name)); !errors.Is(err, fs.ErrNotExist) {
			return err // the new folder was never installed, or its state is unknown
		}
		return os.RemoveAll(live)
	}
	if err := os.RemoveAll(live); err != nil {
		return err
	}
	return os.Rename(old, live)
}
