package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func init() {
	extraCommands["demo"] = func(c *command) handler { return c.demo }
	addHelp(map[string]cmdHelp{
		"demo": {
			summary: "Make a sample grant to try: a new folder with synthetic keys, a small log, a grant for example.test, its bundle and PDF letter, " +
				"and a configuration block for an AI agent. The command asks no server. The sample is a demonstration and authorises nothing.",
			output: "Final outcome: the text of README.txt in the new folder, on standard output. It names the files and gives three checks to try, " +
				"with their exact commands and the result to expect: a target in scope, an excluded target and an activity that the grant does not list.\n" +
				"Standard error says if scopex-mcp was not found, which the configuration for the agent needs.\n" +
				"With --json the folder, the configuration file and the three checks are printed as JSON.\n" +
				"If a step fails, the new folder is removed again.",
		},
	})
}

const (
	demoWord   = "demonstration"
	demoOrigin = "scopex-" + demoWord // Stands in the log key, the grant and every checkpoint.
	demoDays   = 30
	demoNotes  = "DEMONSTRATION ONLY. The keys are synthetic, the organisation does not exist and this grant authorises nothing."

	// An agent may read the first folder. The second holds private keys.
	demoGrants  = "authorisations"
	demoPrivate = "private"
	demoLetter  = demoWord + "-letter.pdf"
	demoConfig  = demoWord + "-mcp.json"
)

// demoCheck is one question to the verifier with the answer to expect.
type demoCheck struct {
	Name     string         `json:"name"`
	Target   string         `json:"target"`
	Activity grant.Activity `json:"activity"`
	Status   verify.Status  `json:"expected_status"`
	InScope  bool           `json:"expected_in_scope"`
	Command  string         `json:"command"`
}

func demoChecks(program string) []demoCheck {
	checks := []demoCheck{
		{Name: "In scope", Target: "https://app.example.test/login", Activity: grant.VulnScan, Status: verify.Valid, InScope: true},
		{Name: "Excluded target", Target: "https://payroll.example.test/", Activity: grant.VulnScan, Status: verify.TargetNotInScope},
		{Name: "Wrong activity", Target: "https://app.example.test/login", Activity: grant.Exploit, Status: verify.ActivityNotAuthorised},
	}
	private := demoPrivate + "/" + demoWord
	for i, check := range checks {
		checks[i].Command = fmt.Sprintf("%s pdf verify %s/%s --target %s --activity %s --log-public-key %s-log.pub --db %s-log.sqlite --log-key %s-log.key",
			program, demoGrants, demoLetter, check.Target, check.Activity, private, private, private)
	}
	return checks
}

type mcpServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

func (c *command) demo(ctx context.Context, args []string) (int, error) {
	f := flags("demo")
	out := f.String("out", "", "New `folder` for the sample. It must not already exist. Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "out"); err != nil {
		return 2, err
	}
	folder, err := filepath.Abs(*out)
	if err != nil {
		return 2, flagError(f, "out", "is not a usable path")
	}
	if !available(folder) {
		return 2, flagError(f, "out", "names something that already exists or cannot be checked; choose an unused path")
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		return 2, flagError(f, "out", fmt.Sprintf("names a folder that cannot be created (%v); choose another", cause(err)))
	}
	agent, found := programPath("scopex-mcp")
	cli, _ := programPath("scopex")
	checks := demoChecks(shellWord(cli))
	text := demoText(folder, checks)
	if err := makeDemo(ctx, folder, agent, text); err != nil {
		if removeErr := os.RemoveAll(folder); removeErr != nil {
			return 2, fmt.Errorf("%w; the new folder could not be removed (%v), delete it yourself", err, cause(removeErr))
		}
		return 2, err
	}
	config := filepath.Join(folder, demoConfig)
	if !found {
		fmt.Fprintf(c.err, "note: scopex-mcp was not found beside this program or on the PATH; put its full path into %s as the command\n", config)
	}
	return 0, c.output(map[string]any{"demonstration": true, "folder": folder, "mcp_config": config, "checks": checks}, strings.TrimSuffix(text, "\n"))
}

// makeDemo fills the new folder with the commands that a user would run, so the
// sample shows what they really do.
func makeDemo(ctx context.Context, folder, agent, text string) error {
	for _, name := range []string{demoGrants, demoPrivate} {
		if err := os.Mkdir(filepath.Join(folder, name), 0o700); err != nil {
			return fmt.Errorf("could not create a folder of the sample: %w", cause(err))
		}
	}
	private := func(name string) string { return filepath.Join(folder, demoPrivate, demoWord+"-"+name) }
	public := func(name string) string { return filepath.Join(folder, demoGrants, name) }
	bundle, letter := public(demoWord+"-bundle.json"), public(demoLetter)
	db, logKey := private("log.sqlite"), private("log.key")
	evidence := canon.Sum([]byte(demoNotes))
	start := time.Now().UTC().Truncate(time.Second)
	for _, step := range [][]string{
		{"keygen", "signer", "-private", private("signer.key"), "-public", private("signer.pub")},
		{"keygen", "tester", "-private", private("tester.key"), "-public", private("tester.pub")},
		{"keygen", "log", "-private", logKey, "-public", private("log.pub"), "-origin", demoOrigin},
		{"org", "add", "-create", "-db", db, "-org", demoWord, "-domains", "example.test",
			"-evidence-digest", base64.StdEncoding.EncodeToString(evidence[:])},
		{"key", "add", "-db", db, "-org", demoWord, "-key-id", demoWord + "-signer", "-public", private("signer.pub"),
			"-assurance", "idp-admin", "-role", "Demonstration signer"},
		{"grant", "new", "-origin", demoOrigin, "-org", demoWord, "-domains", "example.test",
			"-tester-name", "Demonstration Tester", "-tester-key", private("tester.pub"),
			"-target", "*.example.test", "-exclude", "payroll.example.test",
			"-not-before", start.Format(time.RFC3339), "-not-after", start.AddDate(0, 0, demoDays).Format(time.RFC3339),
			"-activities", "recon,vuln-scan", "-constraints", "no-dos",
			"-contact", "demonstration@example.test", "-notes", demoNotes, "-out", private("grant.json")},
		{"grant", "sign", "-grant", private("grant.json"), "-key", private("signer.key"), "-key-id", demoWord + "-signer",
			"-out", private("signature.json")},
		{"grant", "issue", "-db", db, "-grant", private("grant.json"), "-signature", private("signature.json"),
			"-log-key", logKey, "-origin", demoOrigin, "-out", bundle},
		{"pdf", "build", "-bundle", bundle, "-out", letter, "-log-public-key", private("log.pub")},
	} {
		var problem bytes.Buffer
		sample := command{out: io.Discard, err: &problem}
		if sample.run(ctx, step) != 0 {
			return fmt.Errorf("the sample could not be made, 'scopex %s %s' failed: %s", step[0], step[1], strings.TrimSpace(problem.String()))
		}
	}

	// No server can say whether this grant was revoked, or renew its checkpoint,
	// so the agent has to accept both here. A real configuration must not.
	config, err := json.Marshal(map[string]map[string]mcpServer{"mcpServers": {demoOrigin: {Command: agent, Args: []string{
		"--root", filepath.Join(folder, demoGrants),
		"--log-public-key", private("log.pub"), "--origin", demoOrigin,
		"--accept-unchecked-revocation", "--max-checkpoint-age", fmt.Sprintf("%dh", demoDays*24), "--dns-check=false",
	}}}}, jsontext.WithIndent("  "))
	if err != nil {
		return errors.New("could not write the configuration of the sample")
	}
	if err := writeFile(filepath.Join(folder, demoConfig), append(config, '\n'), 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(folder, "README.txt"), []byte(text), 0o600)
}

func demoText(folder string, checks []demoCheck) string {
	var b strings.Builder
	fmt.Fprintf(&b, `DEMONSTRATION ONLY
Every key here is synthetic, the organisation does not exist and the grant
authorises nothing. Do not use these keys or settings for a real grant.

%s
  README.txt        this text
  %s
                    configuration block for an AI agent
  %s/   the bundle and the PDF letter, which an agent may read
  %s/          the keys, the log database, the grant and its signature

The grant allows recon and vuln-scan on *.example.test for %d days and excludes
payroll.example.test.

Three checks to try. Go to the folder first:

  cd %s
`, folder, demoConfig, demoGrants, demoPrivate, demoDays, shellWord(folder))
	for i, check := range checks {
		fmt.Fprintf(&b, "\n%d. %s: expect %s\n\n  %s\n", i+1, check.Name, check.Status, check.Command)
	}
	fmt.Fprintf(&b, `
With an AI agent: copy the block %s from %s
into the MCP configuration of your client. Then ask the agent to call
check_target for %s with the three targets and activities:

`, demoOrigin, demoConfig, demoLetter)
	for _, check := range checks {
		fmt.Fprintf(&b, "  %s, %s: in_scope is %t\n", check.Target, check.Activity, check.InScope)
	}
	b.WriteString(`
The block accepts a grant whose revocation nobody checked, because there is no
server to ask. For real grants leave out --accept-unchecked-revocation and
--max-checkpoint-age and give --server-url instead.
`)
	return b.String()
}

// programPath finds a program of this project beside the running one or on the
// PATH. Without either it returns the bare name.
func programPath(name string) (path string, found bool) {
	file := name
	if goos == "windows" {
		file += ".exe"
	}
	if own, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(own), file)
		if info, err := os.Stat(beside); err == nil && info.Mode().IsRegular() {
			return beside, true
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		if path, err = filepath.Abs(path); err == nil {
			return path, true
		}
	}
	return name, false
}

// shellWord quotes a path for the shell that the user pastes it into.
func shellWord(path string) string {
	plain := !strings.ContainsFunc(path, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("/._-:", r) &&
			(goos != "windows" || r != '\\')
	})
	switch {
	case plain:
		return path
	case goos == "windows":
		return `"` + path + `"`
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}
