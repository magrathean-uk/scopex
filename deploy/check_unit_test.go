// Package deploy_test runs check-unit.sh against a fabricated filesystem.
// Nothing is installed: sudo and the programs that reach the host are stubs.
package deploy_test

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// managed are the paths that the check installs or that the unit writes.
// DynamicUser keeps the state directory under private and links to it.
var managed = []string{
	"/etc/scopexd",
	"/usr/local/bin/scopexd",
	"/etc/systemd/system/scopexd.service",
	"/var/lib/private/scopexd",
	"/var/lib/scopexd",
}

// The sudo stub redirects test, install and rm into FAKE_ROOT and refuses any
// other absolute path. It only records every other command. FAIL_AT makes the
// first command that holds it fail, as an interrupted setup would.
const sudoStub = `#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"$FAKE_LOG"
if [[ -n "${FAIL_AT:-}" && "$*" == *"$FAIL_AT"* ]]; then exit 1; fi
command=$1
shift
case "$command" in test|install|rm) ;; *) exit 0 ;; esac
args=()
for arg in "$@"; do
    case "$arg" in
        "$TMPDIR"/*) ;;
        /etc/*|/usr/local/*|/var/lib/*) arg="$FAKE_ROOT$arg" ;;
        /*) printf 'sudo stub refuses %s\n' "$arg" >&2; exit 99 ;;
    esac
    args+=("$arg")
done
exec "$command" "${args[@]}"
`

// The go stub writes the two programs. With BUILD_STATE set it makes state
// appear at that path meanwhile, and with BUILD_FAILS set it then fails.
const goStub = `#!/usr/bin/env bash
set -eu
if [[ -n "${BUILD_STATE:-}" ]]; then
    mkdir -p "$FAKE_ROOT$BUILD_STATE"
    printf 'kept\n' >"$FAKE_ROOT$BUILD_STATE/data"
fi
[[ -z "${BUILD_FAILS:-}" ]] || exit 1
while [[ "$1" != -o ]]; do shift; done
printf '#!/usr/bin/env bash\nwhile (($#)); do case "$1" in --private|--public) : >"$2"; shift ;; esac; shift; done\n' >"$2/scopex"
printf 'synthetic\n' >"$2/scopexd"
chmod +x "$2/scopex" "$2/scopexd"
`

type host struct {
	root, log, tmp, path string
}

func newHost(t *testing.T) host {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the check is for Linux")
	}
	h := host{root: t.TempDir(), log: filepath.Join(t.TempDir(), "sudo.log"), tmp: t.TempDir()}
	stubs := t.TempDir()
	for name, script := range map[string]string{
		"sudo": sudoStub, "go": goStub,
		"curl": "#!/bin/sh\n", "systemctl": "#!/bin/sh\n[ \"$1\" != show ] || echo 0\n",
	} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The check finds nothing else: a program without a stub fails instead of
	// reaching the host.
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("the check needs bash")
	}
	if err := os.Symlink(bash, filepath.Join(stubs, "bash")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"chmod", "dirname", "install", "mkdir", "mktemp", "rm", "sleep", "test"} {
		real, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("the check needs %s", name)
		}
		// Such a tool may itself be a wrapper that needs the usual PATH.
		script := "#!/bin/sh\nPATH=\"$TOOL_PATH\" exec '" + real + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(stubs, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.path = stubs
	for _, dir := range []string{"/etc/systemd/system", "/usr/local/bin", "/var/lib/private"} {
		if err := os.MkdirAll(h.root+dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h host) check(env ...string) (string, error) {
	cmd := exec.Command("bash", "check-unit.sh")
	// Nothing is inherited: BASH_ENV or an exported function would pass the stubs.
	cmd.Env = []string{"PATH=" + h.path, "TMPDIR=" + h.tmp, "FAKE_ROOT=" + h.root, "FAKE_LOG=" + h.log, "TOOL_PATH=" + os.Getenv("PATH")}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// files lists every entry of the fabricated filesystem with its content.
func (h host) files(t *testing.T) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(h.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		content := entry.Type().String()
		switch {
		case entry.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			content += target
		case entry.Type().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			content += string(data)
		}
		found[strings.TrimPrefix(path, h.root)] = content
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func (h host) commands(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(h.log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// changesNothing requires that nothing ran but the looks before installation.
func (h host) changesNothing(t *testing.T) {
	t.Helper()
	if slices.ContainsFunc(h.commands(t), func(c string) bool { return c != "true" && !strings.HasPrefix(c, "test ") }) {
		t.Errorf("commands ran on a host that the check does not own:\n%s", strings.Join(h.commands(t), "\n"))
	}
}

func TestCheckUnitLeavesExistingStateAlone(t *testing.T) {
	kinds := map[string]func(path string) error{
		"file": func(path string) error { return os.WriteFile(path, []byte("kept\n"), 0o600) },
		"directory": func(path string) error {
			if err := os.Mkdir(path, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(path, "data"), []byte("kept\n"), 0o600)
		},
		"dangling link": func(path string) error { return os.Symlink("missing", path) },
	}
	for _, path := range managed {
		for kind, create := range kinds {
			t.Run(path+" "+kind, func(t *testing.T) {
				h := newHost(t)
				if err := create(h.root + path); err != nil {
					t.Fatal(err)
				}
				before := h.files(t)
				out, err := h.check()
				if err == nil || !strings.Contains(out, path+" exists.") {
					t.Errorf("not refused: %v\n%s", err, out)
				}
				if after := h.files(t); !maps.Equal(after, before) {
					t.Errorf("state changed from %q to %q", before, after)
				}
				h.changesNothing(t)
			})
		}
	}
}

func TestCheckUnitLeavesStateItDidNotInstall(t *testing.T) {
	for name, env := range map[string][]string{"failed build": {"BUILD_FAILS=1"}, "finished build": nil} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			out, err := h.check(append(env, "BUILD_STATE=/var/lib/scopexd")...)
			if err == nil {
				t.Fatalf("not refused:\n%s", out)
			}
			if !strings.HasSuffix(h.files(t)["/var/lib/scopexd/data"], "kept\n") {
				t.Errorf("state that appeared during the build is gone:\n%s", out)
			}
			h.changesNothing(t)
		})
	}
}

func TestCheckUnitStopsWithoutSudo(t *testing.T) {
	h := newHost(t)
	if out, err := h.check("FAIL_AT=true"); err == nil || !strings.Contains(out, "sudo does not work.") {
		t.Errorf("not refused: %v\n%s", err, out)
	}
	if got := h.commands(t); !slices.Equal(got, []string{"true"}) {
		t.Errorf("commands ran without sudo: %q", got)
	}
}

func TestCheckUnitRemovesWhatItInstalled(t *testing.T) {
	for name, failAt := range map[string]string{
		"success":                       "",
		"interrupted after the program": "install -d",
		"interrupted after the config":  "install -m 0600",
		"interrupted at the start":      "systemctl start",
		"interrupted before the finish": "systemctl restart",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			before := h.files(t)
			out, err := h.check("FAIL_AT=" + failAt)
			if (err == nil) != (failAt == "") {
				t.Fatalf("%v\n%s", err, out)
			}
			if after := h.files(t); !maps.Equal(after, before) {
				t.Errorf("left behind: %q\n%s", after, out)
			}
			commands := h.commands(t)
			for _, path := range managed {
				removes := func(c string) bool {
					return strings.HasPrefix(c, "rm ") && slices.Contains(strings.Fields(c), path)
				}
				if !slices.ContainsFunc(commands, removes) {
					t.Errorf("cleanup does not remove %s", path)
				}
			}
		})
	}
}
