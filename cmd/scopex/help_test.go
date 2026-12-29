package main

import (
	"bytes"
	"context"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

var allCommands = []string{
	"keygen signer", "keygen tester", "keygen log", "org add", "key add", "key revoke",
	"key fingerprint", "key prove", "grant new", "grant show", "grant sign", "grant issue",
	"grant revoke", "grant sign-revocation", "tester signup-request", "tester prove", "bundle verify",
	"log checkpoint", "log prove", "log verify-consistency", "log verify-inclusion", "pdf build", "pdf extract",
	"pdf verify", "monitor follow", "anchor witness", "anchor timestamp", "anchor verify",
	"tester signup", "tester join", "tester draft", "tester status", "tester letter", "log audit", "demo",
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	c := command{out: &out, err: &errOut}
	code = c.run(context.Background(), args)
	return code, out.String(), errOut.String()
}

// Printing top-level help must not allocate a handler for every command.
func TestDispatchAllocations(t *testing.T) {
	c := command{out: io.Discard}
	allocs := testing.AllocsPerRun(100, func() {
		c.run(t.Context(), []string{"--help"})
	})
	if allocs >= float64(len(allCommands)) {
		t.Errorf("top-level help used %.0f allocations for %d commands", allocs, len(allCommands))
	}
}

func TestCommandTableAndUsage(t *testing.T) {
	want := slices.Sorted(slices.Values(allCommands))
	if got := slices.Sorted(maps.Keys(commands)); !slices.Equal(got, want) {
		t.Errorf("commands %q, want %q", got, want)
	}
	var listed []string
	for _, line := range strings.Split(usage, "\n") {
		words := strings.Fields(line)
		if !strings.HasPrefix(line, "  ") {
			continue
		}
		if len(words) == 1 {
			listed = append(listed, words[0])
		}
		if len(words) == 2 {
			for _, verb := range strings.Split(words[1], "|") {
				listed = append(listed, words[0]+" "+verb)
			}
		}
	}
	slices.Sort(listed)
	if !slices.Equal(listed, want) {
		t.Errorf("usage lists %q, want %q", listed, want)
	}
}

func TestHelpNamesAcceptedValues(t *testing.T) {
	values := map[string][]string{
		"org add": {string(tlog.OIDCTenant), string(tlog.DNS)},
		"key add": {string(tlog.IDPAdmin), string(tlog.IDPMember), string(tlog.SignerDomainControl), string(sig.Ed25519), string(sig.WebAuthn)},
	}
	for _, activity := range grant.Activities() {
		values["grant new"] = append(values["grant new"], string(activity)+": "+strings.TrimSuffix(activity.Meaning(), "."))
	}
	for _, flag := range grant.ConstraintFlags() {
		values["grant new"] = append(values["grant new"], string(flag))
	}
	values["grant new"] = append(values["grant new"], "domain:", "cidr:", "url:", "cloud-account:", "app:")
	for name, words := range values {
		_, out, _ := runCLI(append(strings.Fields(name), "-h")...)
		flat := strings.Join(strings.Fields(out), " ")
		for _, word := range words {
			if !strings.Contains(flat, word) {
				t.Errorf("%s help lacks %q", name, word)
			}
		}
	}
	if _, out, _ := runCLI("org", "add", "-h"); strings.Contains(out, string(tlog.ESeal)) {
		t.Error("org add offers a method that nothing can check")
	}
	// Each selector in the help must be one that the parser accepts.
	for _, word := range strings.Fields(descSelectors) {
		if word = strings.TrimRight(word, ",."); strings.ContainsAny(word, "*/.:") && word != "Forms:" {
			if _, err := grant.ParseSelector(word); err != nil {
				t.Errorf("selector %q in the help: %v", word, err)
			}
		}
	}
}

func TestHelpEveryCommand(t *testing.T) {
	for _, name := range allCommands {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCLI(append(strings.Fields(name), "-h")...)
			if code != 0 || errOut != "" {
				t.Fatalf("-h: exit %d, stderr %q", code, errOut)
			}
			for i, line := range strings.Split(out, "\n") {
				if n := utf8.RuneCountInString(line); n > 80 {
					t.Errorf("line %d is %d columns: %q", i+1, n, line)
				}
			}
			for _, bad := range []string{"(default", "Default: -1", "Default: 0", "Usage of "} {
				if strings.Contains(out, bad) {
					t.Errorf("help contains %q", bad)
				}
			}
			for _, want := range []string{"Usage: scopex " + name + " ", "\nFlags:\n", "\nOutput:\n", "--json"} {
				if !strings.Contains(out, want) {
					t.Errorf("help lacks %q", want)
				}
			}
			// A description never starts on the flag's own line.
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "  -") && strings.Contains(line, ". ") {
					t.Errorf("description on the flag line: %q", line)
				}
			}
		})
	}
}

func TestHelpKeyPhrases(t *testing.T) {
	cases := map[string][]string{
		"log prove":      {"Default: the size of the latest saved checkpoint", "printed in full on standard output", "nothing on standard output is shortened"},
		"log checkpoint": {"only the summary 'checkpoint saved at size N'", "Without -out, the signed checkpoint itself"},
		"anchor witness": {"Default: the latest checkpoint.", "Default: 1.", "'N witness cosignature(s) attached'"},
		"anchor verify": {"Default: every -witness-key given", "Default: the latest.", "'witness quorum verified'",
			"'Bitcoin timestamp verified at height H (TIME)'"},
		"anchor timestamp": {"'timestamp proof pending'", "'Bitcoin timestamp proof verified and stored'", "Pending:", "Final outcome", "Ctrl-C"},
		"grant new":        {"Returned value:", "complete and alone"},
		"grant issue":      {"Partial result:", "'grant issued at leaf N'"},
		"bundle verify":    {"valid-with-warnings", "target-partially-excluded", "activity-not-authorised", "tester-unbound", "Default: 24 hours."},
		"pdf verify":       {"valid-with-warnings", "Required."},
		"monitor follow": {"index type organisation identity time", "RFC 3339", "normally UTC", "Quiet periods print nothing",
			"Ctrl-C", "A wrapped line is still one event", "Default: 1 minute.", "Default: scopex-monitor-ID.json in the current"},
		"org add":                {"Default: scopex.sqlite.", "Default: oidc-tenant."},
		"pdf build":              {"'PDF built'", "BUNDLE, if given, must come first"},
		"pdf extract":            {"'Bundle extracted'"},
		"grant sign-revocation":  {"-options", "'scopex grant revoke -signature'"},
		"log verify-inclusion":   {"valid or invalid"},
		"log verify-consistency": {"valid or invalid"},
		"log audit":              {"valid or invalid", "Nothing is changed"},
		"tester signup":          {"never printed", "all its earlier tokens end", "'scopex tester signup-request'"},
		"tester join":            {"Default: standard input", "never belongs on the command line"},
		"tester draft":           {"Returned value:", "Run the same command again"},
		"tester status":          {"pending, issued, revoked or expired"},
		"tester letter":          {"'letter built'", "Required."},
		"tester prove":           {"scopexd accepts at most 4,096 bytes."},
		"demo":                   {"asks no server", "authorises nothing"},
	}
	for name, phrases := range cases {
		_, out, _ := runCLI(append(strings.Fields(name), "-h")...)
		flat := strings.Join(strings.Fields(out), " ")
		for _, p := range phrases {
			if !strings.Contains(flat, p) {
				t.Errorf("%s help lacks %q", name, p)
			}
		}
	}
}

func TestUsageErrorsNameCommandAndHideValues(t *testing.T) {
	const secret = "SECRETVALUE"
	for _, name := range allCommands {
		parts := strings.Fields(name)
		help := "run 'scopex " + name + " -h' for usage"
		cases := []struct {
			args []string
			want string
		}{
			{[]string{"-nosuchflag"}, "scopex " + name + ": unknown flag -nosuchflag; " + help},
			{[]string{"--nosuchflag=" + secret}, "scopex " + name + ": unknown flag -nosuchflag; " + help},
			{[]string{"---" + secret}, "scopex " + name + ": invalid flag syntax; " + help},
			{[]string{"-=" + secret}, "scopex " + name + ": invalid flag syntax; " + help},
		}
		if !strings.HasPrefix(name, "pdf ") {
			cases = append(cases, struct {
				args []string
				want string
			}{[]string{secret}, "scopex " + name + ": unexpected argument; " + help})
		} else {
			cases = append(cases, struct {
				args []string
				want string
			}{[]string{"first", secret}, "scopex " + name + ": unexpected argument; " + help})
		}
		for _, tc := range cases {
			code, out, errOut := runCLI(append(append([]string{}, parts...), tc.args...)...)
			if code != 2 || out != "" {
				t.Errorf("%s %v: exit %d, stdout %q", name, tc.args, code, out)
			}
			msg := strings.TrimSuffix(errOut, "\n")
			if !strings.HasPrefix(msg, tc.want) {
				t.Errorf("%s %v: message %q, want prefix %q", name, tc.args, msg, tc.want)
			}
			if strings.Contains(errOut, secret) {
				t.Errorf("%s %v: message echoes the supplied value: %q", name, tc.args, errOut)
			}
		}
	}
}

func TestUsageErrorsForValues(t *testing.T) {
	const secret = "SECRETVALUE"
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"log", "prove", "-from", secret}, "scopex log prove: flag -from has an invalid value; run 'scopex log prove -h' for usage"},
		{[]string{"log", "prove", "-from"}, "scopex log prove: flag -from needs a value; run 'scopex log prove -h' for usage"},
		{[]string{"monitor", "follow", "-once=" + secret}, "scopex monitor follow: flag -once has an invalid value; run 'scopex monitor follow -h' for usage"},
		{[]string{"monitor", "follow", "-interval", secret}, "scopex monitor follow: flag -interval has an invalid value; run 'scopex monitor follow -h' for usage"},
		{[]string{"log", "prove", "-from", "1 for -db: " + secret}, "scopex log prove: flag -from has an invalid value; run 'scopex log prove -h' for usage"},
	}
	for _, tc := range cases {
		code, out, errOut := runCLI(tc.args...)
		if code != 2 || out != "" || strings.TrimSuffix(errOut, "\n") != tc.want {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errOut)
		}
		if strings.Contains(errOut, secret) {
			t.Errorf("%v echoes the supplied value", tc.args)
		}
	}
}

func TestWrap(t *testing.T) {
	got := wrap("one two three", "> ", "  ")
	if got != "> one two three\n" {
		t.Fatalf("wrap: %q", got)
	}
	long := strings.Repeat("word ", 30)
	for _, line := range strings.Split(strings.TrimSuffix(wrap(long, "      ", "      "), "\n"), "\n") {
		if len(line) > helpWidth || !strings.HasPrefix(line, "      word") {
			t.Fatalf("bad line %q", line)
		}
	}
}
