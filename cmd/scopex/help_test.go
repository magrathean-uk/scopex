package main

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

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

	if code, out, errOut := runCLI("--help"); code != 0 || out != usage || errOut != "" {
		t.Errorf("--help: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, name := range allCommands {
		code, out, errOut := runCLI(append(strings.Fields(name), "-h")...)
		if code != 0 || errOut != "" {
			t.Errorf("%s -h: exit %d, stderr %q", name, code, errOut)
		}
		for _, part := range []string{"Usage: scopex " + name + " ", "\nFlags:\n", "\nOutput:\n", "--json"} {
			if !strings.Contains(out, part) {
				t.Errorf("%s help lacks %q", name, part)
			}
		}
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

	// A bad or missing flag value is reported by the flag's name, and nothing
	// more. The last value is crafted to look like the parser's own message.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"log", "prove", "-from", secret}, "scopex log prove: flag -from has an invalid value; run 'scopex log prove -h' for usage"},
		{[]string{"log", "prove", "-from"}, "scopex log prove: flag -from needs a value; run 'scopex log prove -h' for usage"},
		{[]string{"monitor", "follow", "-once=" + secret}, "scopex monitor follow: flag -once has an invalid value; run 'scopex monitor follow -h' for usage"},
		{[]string{"monitor", "follow", "-interval", secret}, "scopex monitor follow: flag -interval has an invalid value; run 'scopex monitor follow -h' for usage"},
		{[]string{"log", "prove", "-from", "1 for -db: " + secret}, "scopex log prove: flag -from has an invalid value; run 'scopex log prove -h' for usage"},
	} {
		code, out, errOut := runCLI(tc.args...)
		if code != 2 || out != "" || strings.TrimSuffix(errOut, "\n") != tc.want {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errOut)
		}
		if strings.Contains(errOut, secret) {
			t.Errorf("%v echoes the supplied value", tc.args)
		}
	}
}
