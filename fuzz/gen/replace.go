package main

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// replaceFolders gives each named folder below root exactly these files. It writes all of them to a staging folder
// first and only then swaps the folders by renaming, so that a run that fails or is stopped while it writes leaves
// the previous set as it was. If a swap fails, the swaps before it are undone.
func replaceFolders(root string, folders map[string]map[string][]byte) error {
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
		err := swap(root, stage, name)
		if err == nil {
			continue
		}
		for _, name := range names[:i+1] {
			if undo := putBack(root, stage, name); undo != nil {
				return fmt.Errorf("%w; some previous files are still in %s: %w", err, stage, undo)
			}
		}
		return errors.Join(err, os.RemoveAll(stage))
	}
	return os.RemoveAll(stage)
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
	if _, err := os.Lstat(old); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(stage, "new", name)); err == nil {
			return nil // the swap moved nothing, so what is there now is not ours
		}
		return os.RemoveAll(live)
	}
	if err := os.RemoveAll(live); err != nil {
		return err
	}
	return os.Rename(old, live)
}
