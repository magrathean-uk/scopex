//go:build !fuzzbuild

package harness

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The build script runs here with stand-ins for Go, clang and the fuzz builder, which only create the file named by -o.
func TestBuildScriptTargets(t *testing.T) {
	tools := t.TempDir()
	stub := filepath.Join(tools, "go")
	const script = "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" != -o ] || : > \"$2\"; shift; done\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	all := []string{"bundle_decode_verify", "scope_match", "pdfcarrier_extract", "extract"}
	for _, tc := range []struct {
		name        string
		args, built []string // nothing built: the script has to refuse the arguments
	}{
		{"no names", nil, all},
		{"all names", all, all},
		{"one name", []string{"extract"}, []string{"extract"}},
		{"misspelt name", []string{"extrct"}, nil},
		{"misspelt name after a good one", []string{"extract", "scope_mtach"}, nil},
		{"two names in one argument", []string{"extract scope_match"}, nil},
		{"empty name", []string{""}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fz := filepath.Join(t.TempDir(), "fz")
			cmd := exec.Command("bash", append([]string{filepath.Join("..", "hostman-build.sh")}, tc.args...)...)
			cmd.Env = append(os.Environ(), "FZ="+fz, "CC="+stub, "GO118_FUZZ_BUILD_BIN="+stub,
				"PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if tc.built == nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "no target named") {
					t.Errorf("got %v, want exit status 2\n%s", err, out)
				}
				if _, err := os.Stat(fz); !os.IsNotExist(err) {
					t.Errorf("the refused build wrote to its output folder (%v)", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			files, err := os.ReadDir(filepath.Join(fz, "bin"))
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 2*len(tc.built) {
				t.Errorf("%d files built, want two for each of %v", len(files), tc.built)
			}
			for _, name := range tc.built {
				for _, file := range []string{name, name + ".asan"} {
					if _, err := os.Stat(filepath.Join(fz, "bin", file)); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
}
