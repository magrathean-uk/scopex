// Package scripts_test runs the scripts of this folder against stubs.
package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The go stub links two packages of one synthetic module on each platform and
// records the platform.
const licenceGoStub = `#!/usr/bin/env bash
set -eu
case "$1" in
    env) printf '%s\n' "$FAKE_ROOT/go" ;;
    list)
        printf '%s/%s\n' "$GOOS" "$GOARCH" >>"$FAKE_ROOT/platforms"
        for folder in first second; do
            printf 'example.test/module\tv1.0.0\t%s\t%s\n' "$FAKE_ROOT/module" "$FAKE_ROOT/module/$folder"
        done ;;
    *) exit 99 ;;
esac
`

// The find stub cannot open the folder FAIL_AT.
const licenceFindStub = `#!/usr/bin/env bash
set -eu
if [[ -n "${FAIL_AT:-}" && "$1" == "$FAKE_ROOT/$FAIL_AT" ]]; then
    printf 'find: %s: Permission denied\n' "$1" >&2
    exit 1
fi
PATH="$TOOL_PATH" exec find "$@"
`

func TestThirdPartyLicences(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("the script needs bash")
	}
	script, err := os.ReadFile("third-party-licenses.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, content := range map[string]string{
		"repo/scripts/third-party-licenses.sh": string(script),
		"stubs/go":                             licenceGoStub,
		"stubs/find":                           licenceFindStub,
		"go/LICENSE":                           "go licence\n",
		"module/LICENSE":                       "root licence\n",
		"module/first/NOTICE":                  "first notice\r\n",
		"module/second/NOTICE":                 "second notice",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(root, "repo", "THIRD_PARTY_LICENSES")
	run := func(failAt string, args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{filepath.Join(root, "repo/scripts/third-party-licenses.sh")}, args...)...)
		cmd.Env = []string{
			"PATH=" + filepath.Join(root, "stubs") + string(os.PathListSeparator) + os.Getenv("PATH"),
			"TOOL_PATH=" + os.Getenv("PATH"), "TMPDIR=" + t.TempDir(), "FAKE_ROOT=" + root, "FAIL_AT=" + failAt,
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if out, err := run(""); err != nil {
		t.Fatalf("generation failed: %v\n%s", err, out)
	}
	if got, want := read(filepath.Join(root, "platforms")), "linux/amd64\nlinux/arm64\ndarwin/amd64\ndarwin/arm64\nwindows/amd64\n"; got != want {
		t.Errorf("platforms = %q, want %q", got, want)
	}
	complete := read(output)
	rule := strings.Repeat("-", 80)
	var sections strings.Builder
	for _, section := range [][2]string{
		{"Go standard library and runtime: LICENSE", "go licence"},
		{"example.test/module v1.0.0: LICENSE", "root licence"},
		{"example.test/module v1.0.0: first/NOTICE", "first notice"},
		{"example.test/module v1.0.0: second/NOTICE", "second notice"},
	} {
		sections.WriteString("\n" + rule + "\n" + section[0] + "\n" + rule + "\n\n" + section[1] + "\n")
	}
	if !strings.HasSuffix(complete, "https://mozilla.org/MPL/2.0/.\n"+sections.String()) {
		t.Errorf("unexpected output:\n%s", complete)
	}
	if out, err := run("", "--check"); err != nil {
		t.Errorf("the check refuses complete output: %v\n%s", err, out)
	}

	// The module's own folder is scanned after each package, so a scan that
	// succeeds always follows a failed one.
	for _, folder := range []string{"module/first", "module/second", "module"} {
		for _, args := range [][]string{nil, {"--check"}} {
			t.Run(strings.Join(append([]string{folder}, args...), " "), func(t *testing.T) {
				out, err := run(folder, args...)
				if err == nil {
					t.Error("a failed scan was accepted")
				}
				if !strings.Contains(out, "Could not collect the licence texts.") {
					t.Errorf("the failure is not reported:\n%s", out)
				}
				if read(output) != complete {
					t.Error("the previous output was replaced")
				}
			})
		}
	}
}
