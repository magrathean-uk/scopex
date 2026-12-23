package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
)

func TestDemo(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "a sample")
	code, out, errOut := runCLI("--json", "demo", "--out", folder)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	var result struct {
		Demonstration bool        `json:"demonstration"`
		Folder        string      `json:"folder"`
		Config        string      `json:"mcp_config"`
		Checks        []demoCheck `json:"checks"`
	}
	if err := canon.Decode([]byte(out), &result); err != nil || !result.Demonstration || result.Folder != folder || len(result.Checks) != 3 {
		t.Fatalf("result %q, %v", out, err)
	}

	// The printed commands must give the promised results as they stand.
	readme, err := os.ReadFile(filepath.Join(folder, "README.txt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(folder)
	for _, check := range result.Checks {
		if !bytes.Contains(readme, []byte("  "+check.Command+"\n")) {
			t.Errorf("README.txt lacks the command of %q", check.Name)
		}
		_, args, _ := strings.Cut(check.Command, " pdf verify ")
		code, out, errOut := runCLI(append([]string{"pdf", "verify"}, strings.Fields(args)...)...)
		if out != string(check.Status)+"\n" || (code == 0) != check.InScope {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want %s", check.Name, code, out, errOut, check.Status)
		}
	}

	var config struct {
		Servers map[string]mcpServer `json:"mcpServers"`
	}
	raw, err := os.ReadFile(result.Config)
	if err != nil || canon.Decode(raw, &config) != nil {
		t.Fatalf("configuration %q, %v", raw, err)
	}
	args := config.Servers[demoOrigin].Args
	if len(args) < 2 || args[0] != "--root" || args[1] != filepath.Join(folder, demoGrants) {
		t.Fatalf("arguments for the agent's server: %q", args)
	}
	// The agent can read everything below its root, so no key may lie there.
	entries, err := os.ReadDir(args[1])
	if err != nil || len(entries) != 2 {
		t.Errorf("files that the agent can read: %v, %v", entries, err)
	}
	err = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if !strings.Contains(entry.Name(), demoWord) && !strings.Contains(strings.ToLower(string(data)), demoWord) {
			t.Errorf("%s does not say that it is a demonstration", entry.Name())
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
}

func TestDemoNeverTouchesAnExistingFolder(t *testing.T) {
	w := workspace{t: t, dir: t.TempDir()}
	w.write("mine", "the only copy")
	for _, path := range []string{w.dir, w.path("mine"), w.path("missing/folder")} {
		if _, errOut := w.run(2, "demo", "-out", path); !strings.Contains(errOut, "flag -out names") || strings.Contains(errOut, w.dir) {
			t.Errorf("stderr %q", errOut)
		}
	}
	if string(w.read("mine")) != "the only copy" {
		t.Error("an existing file was changed")
	}
}

func TestShellWord(t *testing.T) {
	for _, tc := range []struct{ system, path, want string }{
		{"linux", "/tmp/sample-1", "/tmp/sample-1"},
		{"linux", "/tmp/a sample", "'/tmp/a sample'"},
		{"linux", "/tmp/it's $HOME", `'/tmp/it'\''s $HOME'`},
		{"windows", `C:\sample`, `C:\sample`},
		{"windows", `C:\a sample`, `"C:\a sample"`},
	} {
		replace(t, &goos, tc.system)
		if got := shellWord(tc.path); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.path, got, tc.want)
		}
	}
}
