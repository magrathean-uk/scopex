package main

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// tree returns every file below a folder with its content.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[strings.TrimPrefix(path, root)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Runs the command itself on a copy of what it reads: once with a golden bundle that it cannot reproduce, which has
// to leave the previous set alone, and once with the real one.
func TestGenerator(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, folder := range []string{"oracle/universe", "dishonest", "seeds/bundle_decode_verify", "seeds/scope_match",
		"seeds/pdfcarrier_extract", "seeds/extract"} {
		write(t, filepath.Join(root, "fuzz", folder, "previous"), []byte("previous"))
	}
	before := tree(t, filepath.Join(root, "fuzz"))
	goldenCopy := filepath.Join(root, "testdata", "golden", "bundle.json")

	write(t, goldenCopy, append(bytes.Clone(golden), '\n'))
	out, err := exec.Command("go", "run", ".", root).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "golden bundle differs") {
		t.Fatalf("another golden bundle was accepted: %v\n%s", err, out)
	}
	if !maps.Equal(before, tree(t, filepath.Join(root, "fuzz"))) {
		t.Error("a failed run changed the previous set")
	}

	write(t, goldenCopy, golden)
	if out, err := exec.Command("go", "run", ".", root).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	after := tree(t, filepath.Join(root, "fuzz"))
	for name := range before {
		if _, ok := after[name]; ok {
			t.Errorf("%s was not replaced", name)
		}
	}
	if !maps.Equal(tree(t, filepath.Join(root, "fuzz", "oracle", "universe")), tree(t, filepath.Join("..", "oracle", "universe"))) {
		t.Error("the generated universe differs from the one in fuzz/oracle/universe")
	}
}

// Cancel as soon as the first folder has been installed.
type cancelAfterInstall struct {
	context.Context
	installed string
}

func (c cancelAfterInstall) Err() error {
	if _, err := os.Stat(c.installed); err == nil {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestReplaceFolders(t *testing.T) {
	files := map[string][]byte{"new": []byte("new")}
	for _, tc := range []struct {
		name      string
		folders   map[string]map[string][]byte
		installed string // cancel once this file is there
		want      error  // nil: any error
	}{
		{"a file cannot be written", map[string]map[string][]byte{"a": files, "b": {"no/such/folder": nil}}, "", nil},
		{"a new folder comes before the failed swap", map[string]map[string][]byte{"a": files, "added": files, "file/b": files}, "", nil},
		{"a folder cannot be swapped", map[string]map[string][]byte{"a": files, "file/b": files}, "", nil},
		{"interrupted during installation", map[string]map[string][]byte{"a": files, "b": files}, "a/new", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, filepath.Join(root, "a", "previous"), []byte("previous A"))
			write(t, filepath.Join(root, "b", "previous"), []byte("previous B"))
			write(t, filepath.Join(root, "file"), nil)
			before := tree(t, root)
			ctx := t.Context()
			if tc.installed != "" {
				ctx = cancelAfterInstall{Context: ctx, installed: filepath.Join(root, tc.installed)}
			}
			if err := replaceFolders(ctx, root, tc.folders); err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want an error (%v)", err, tc.want)
			}
			if after := tree(t, root); !maps.Equal(before, after) {
				t.Errorf("the previous set changed: %v", after)
			}
		})
	}
}
