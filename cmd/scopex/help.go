package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// helpWidth is the widest line any help text may use.
const helpWidth = 80

// Descriptions shared by several commands. Each states the effective default
// once, in words. The numeric sentinels some flags use internally (-1, 0) are
// never shown as defaults.
var (
	descDBExisting = "Existing SQLite database `file`. Default: " + localDatabase + "."
	descLogKey     = "Private signed-note log key `file`."
	descOrigin     = "Log origin. Default: " + localOrigin + "."
	descPinnedOrig = "Expected log origin. Default: the name of the pinned log key. It must match that name."
	descLogPublic  = "Trusted signed-note log public key `file`."
	descPinnedKey  = "Independently obtained signed-note log verifier `key` (the key text, not a file)."
	descTarget     = "Concrete target to check against the grant's scope. Required."
	descActivity   = "Activity to check against the grant's activities and constraints, for example recon or dos. Default: no activity check."
	descEvalTime   = "Evaluation `time` in RFC 3339. Default: now."
	descRP         = "Trusted WebAuthn relying party `ID`."
	descOrigins    = "Trusted WebAuthn `origin`. Repeatable."
	descMaxAge     = "Maximum age of an offline checkpoint. Default: 24 hours."
	descMinSigners = "Number of distinct signer keys required. It counts keys, not people: one person with two keys counts twice. Default: 1."
	descStrong     = "Require enough admin or domain-control signers."
	descDNS        = "Check each signing key against the _scopex TXT records of the organisation's domain, using the system resolver. Implies -require-independent-identity, so a key that is not found there gives valid-with-warnings. -dns-check=false does not imply it."
	descIndep      = "Give valid-with-warnings when only the log operator vouches for the signers. Here only a successful -dns-check shows more than that. Already implied by -dns-check."
	descRevokeAt   = "Revocation `time` in RFC 3339. Default: now. Must not be in the future."
	descOrg        = "Organisation `ID`. Required."
	descSignerKey  = "Signer key `ID`. Required."
	descEd25519Key = "Private Ed25519 signer key `file`."
	descGrantFile  = "Canonical grant `file`. Required."
	descServer     = "Public `origin` of the server, such as https://scopex.example.test. Type it yourself, never copy it from the server's answer. Required."
	descUserVerify = "Refuse a passkey signature that was made without a PIN or biometric check. Default: on. Turn it off with -require-user-verification=false."
	descJSON       = "Print each result as JSON instead of plain text. Accepted anywhere on the command line."
)

// newFile describes an output file that must not exist yet.
func newFile(what string) string {
	return "New " + what + " `file`. It must not already exist."
}

var (
	descMethods = "Identity method: " + string(tlog.OIDCTenant) + " or " + string(tlog.DNS) +
		". Default: " + string(tlog.OIDCTenant) + ". The command checks neither the evidence nor the domain's DNS record: " +
		"the level goes into the log for good, on your word."
	descAlgs = "Signature algorithm: " + string(sig.Ed25519) + " or " + string(sig.WebAuthn) +
		". Default: " + string(sig.Ed25519) + "."
	descAssurance = "Signer assurance level, fixed once logged. Default: " + string(tlog.IDPMember) + ". " +
		string(tlog.IDPAdmin) + ": counts as a strong signer and adds no warning. " +
		string(tlog.SignerDomainControl) + ": the same, but treated as " + string(tlog.IDPMember) +
		" unless -dns-check finds the key. " +
		string(tlog.IDPMember) + ": not a strong signer. A grant without enough strong signers verifies as " +
		"valid-with-warnings at best, with exit status 1."

	// verdictWords lists every result word of a verification, spelled as printed.
	verdictWords = strings.Join([]string{
		string(verify.Valid), string(verify.ValidWithWarnings), string(verify.Invalid),
		string(verify.Expired), string(verify.NotYetValid), string(verify.Revoked),
		string(verify.TargetNotInScope), string(verify.TargetPartiallyExcluded),
		string(verify.Unverifiable), string(verify.ActivityNotAuthorised), string(verify.TesterNotBound),
	}, ", ")
)

const verifyOutput = "Final outcome: one result word on standard output, " +
	"spelled exactly as one of these: %s.\n" +
	"The exit status is 0 for valid only. It is 1 for every other result word, " +
	"including valid-with-warnings. Status 2 means the check could not run " +
	"(for example an unreadable file or a bad flag): the reason is on standard error " +
	"and nothing is printed on standard output.\n" +
	"Without --json the verdict's reason codes follow on one line of standard error, if there are any. " +
	"Read them for valid too, because some name a check that did not run: tester_unbound means that nobody " +
	"proved to hold the tester key, activity_unchecked that no -activity was given, and witness_unchecked " +
	"that no witness key was given. Without a source for revocation the code is revocation_unchecked and " +
	"the result is valid-with-warnings at best.\n" +
	"With --json the whole verdict is printed, with reasons and warnings, instead of the word alone."

// flagsRequired reports the first of the named flags that has no value.
func flagsRequired(f *flag.FlagSet, names ...string) error {
	for _, name := range names {
		if f.Lookup(name).Value.String() == "" {
			return flagError(f, name, "is required")
		}
	}
	return nil
}

const windowsNote = "\nOn Windows key files and databases get no owner-only protection. They keep the access " +
	"rights of their folder, so choose a private one."

const leafNote = "N is the leaf number of the new log entry."

// cmdHelp is the explanatory text of one command.
type cmdHelp struct {
	synopsis string // text after "scopex <command>", default "[flags]"
	summary  string
	output   string // paragraphs separated by newlines
}

// helpTable holds the explanatory text of every command. Each command file adds
// its own entries.
var helpTable = map[string]cmdHelp{}

func addHelp(entries map[string]cmdHelp) {
	maps.Copy(helpTable, entries)
}

// printHelp writes the help for one command.
func printHelp(w io.Writer, f *flag.FlagSet) {
	h := helpTable[f.Name()]
	synopsis := h.synopsis
	if synopsis == "" {
		synopsis = "[flags]"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: scopex %s %s\n\n", f.Name(), synopsis)
	if h.summary != "" {
		b.WriteString(wrap(h.summary, "", ""))
		b.WriteString("\n")
	}
	b.WriteString("Flags:\n")
	f.VisitAll(func(fl *flag.Flag) {
		value, usage := flag.UnquoteUsage(fl)
		head := "  -" + fl.Name
		if value != "" {
			head += " " + value
		}
		b.WriteString(head + "\n")
		b.WriteString(wrap(usage, "      ", "      "))
	})
	if h.output != "" {
		b.WriteString("\nOutput:\n")
		for _, para := range strings.Split(h.output, "\n") {
			if strings.HasPrefix(para, "  ") {
				b.WriteString(wrap(strings.TrimLeft(para, " "), "    ", "      "))
			} else {
				b.WriteString(wrap(para, "  ", "  "))
			}
		}
	}
	b.WriteString("\nGlobal flag:\n  --json\n")
	b.WriteString(wrap(descJSON, "      ", "      "))
	io.WriteString(w, b.String())
}

// wrap breaks text at spaces so that no line exceeds helpWidth columns. A
// word longer than the room available is kept whole on its own line.
func wrap(text, first, rest string) string {
	var b strings.Builder
	line, prefix := first, first
	empty := true
	for _, word := range strings.Fields(text) {
		if !empty && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > helpWidth {
			b.WriteString(line + "\n")
			line, prefix = rest, rest
			empty = true
		}
		if empty {
			line = prefix + word
			empty = false
		} else {
			line += " " + word
		}
	}
	if !empty {
		b.WriteString(line + "\n")
	}
	return b.String()
}

var (
	unknownFlag  = regexp.MustCompile(`^flag provided but not defined: -(.+)$`)
	needsArg     = regexp.MustCompile(`^flag needs an argument: -(.+)$`)
	invalidValue = regexp.MustCompile(`^invalid (?:boolean )?value .* for (?:flag )?-(\S+?): `)
	flagName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$`)
)

// flagError reports a problem with one flag. It never includes the value.
func flagError(f *flag.FlagSet, name, problem string) error {
	return fmt.Errorf("scopex %s: flag -%s %s; run 'scopex %s -h' for usage", f.Name(), name, problem, f.Name())
}

// refuseEmpty reports a flag that was given with an empty value, as happens
// with an unset shell variable. An omitted flag, and the one named skip, pass.
func refuseEmpty(f *flag.FlagSet, skip string) error {
	empty := ""
	f.Visit(func(fl *flag.Flag) {
		blank := fl.Value.String() == ""
		if list, ok := fl.Value.(*stringsFlag); ok {
			blank = slices.Contains(*list, "")
		}
		if blank && fl.Name != skip && empty == "" {
			empty = fl.Name
		}
	})
	if empty != "" {
		return flagError(f, empty, "needs a value")
	}
	return nil
}

// usageError turns a flag package parse error into a message that names the
// command and its help form. It never repeats a supplied value; flag names are
// repeated only when they are plain.
func usageError(f *flag.FlagSet, err error) error {
	name := f.Name()
	help := fmt.Sprintf("run 'scopex %s -h' for usage", name)
	text := err.Error()
	if m := unknownFlag.FindStringSubmatch(text); m != nil {
		if flagName.MatchString(m[1]) {
			return fmt.Errorf("scopex %s: unknown flag -%s; %s", name, m[1], help)
		}
		return fmt.Errorf("scopex %s: unknown flag; %s", name, help)
	}
	if m := needsArg.FindStringSubmatch(text); m != nil && f.Lookup(m[1]) != nil {
		return fmt.Errorf("scopex %s: flag -%s needs a value; %s", name, m[1], help)
	}
	if m := invalidValue.FindStringSubmatch(text); m != nil && f.Lookup(m[1]) != nil {
		return fmt.Errorf("scopex %s: flag -%s has an invalid value; %s", name, m[1], help)
	}
	return fmt.Errorf("scopex %s: invalid flag syntax; %s", name, help)
}
