package main

import (
	"flag"
	"fmt"
	"io"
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
	descDB         = "SQLite database `file`. Default: " + localDatabase + "."
	descDBCreated  = descDB + " Created if it does not exist; its full path is then printed on standard error."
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
	descOrg        = "Organisation `ID`."
	descSignerKey  = "Signer key `ID`."
	descEd25519Key = "Private Ed25519 signer key `file`."
	descGrantFile  = "Canonical grant `file`."
	descJSON       = "Print each result as JSON instead of plain text. Accepted anywhere on the command line."
)

// newFile describes an output file that must not exist yet.
func newFile(what string) string {
	return "New " + what + " `file`. It must not already exist."
}

var (
	descMethods = "Identity method: " + string(tlog.OIDCTenant) + ", " + string(tlog.DNS) +
		" or " + string(tlog.ESeal) + ". Default: " + string(tlog.OIDCTenant) + "."
	descAlgs = "Signature algorithm: " + string(sig.Ed25519) + " or " + string(sig.WebAuthn) +
		". Default: " + string(sig.Ed25519) + "."
	descAssurance = "Signer assurance level, fixed once logged. Default: " + string(tlog.IDPMember) + ". " +
		string(tlog.IDPAdmin) + ": counts as a strong signer and adds no warning. " +
		string(tlog.SignerDomainControl) + ": the same, but treated as " + string(tlog.IDPMember) +
		" when -dns-check does not find the key. " +
		string(tlog.IDPMember) + ": a grant with such a signer verifies as valid-with-warnings at best, with exit status 1."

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
	"Read them for valid too: revocation_unchecked means that no revocation check ran, and " +
	"tester_unbound that nobody proved to hold the tester key. Without -activity no activity is " +
	"checked, and no code says so.\n" +
	"With --json the whole verdict is printed, with reasons and warnings, instead of the word alone."

const windowsNote = "\nOn Windows key files and databases get no owner-only protection. They keep the access " +
	"rights of their folder, so choose a private one."

const leafNote = "N is the leaf number of the new log entry."

// cmdHelp is the explanatory text of one command.
type cmdHelp struct {
	synopsis string // text after "scopex <command>", default "[flags]"
	summary  string
	output   string // paragraphs separated by newlines
}

var helpTable = map[string]cmdHelp{
	"keygen signer": {summary: "Generate an Ed25519 key pair for a grant signer.", output: keygenOutput},
	"keygen tester": {summary: "Generate an Ed25519 key pair for a tester.", output: keygenOutput},
	"keygen log":    {summary: "Generate a signed-note key pair for the transparency log.", output: keygenOutput},
	"org add": {
		summary: "Register an organisation, its verified domains and its identity evidence in the log. " +
			"Use -evidence or -evidence-digest, not both.",
		output: "Final outcome: 'organisation registered at leaf N' on standard output. " + leafNote +
			"\nWith --json the leaf number is printed as JSON." + windowsNote,
	},
	"key add": {
		summary: "Enrol a signer's public key for an organisation. The database must already exist.",
		output: "Final outcome: 'key enrolled at leaf N' on standard output. " + leafNote +
			"\nFor an " + string(tlog.IDPMember) + " key, standard error says what that level means for verification.",
	},
	"key revoke": {
		summary: "Revoke an enrolled signer key. The database must already exist.",
		output:  "Final outcome: 'key revoked at leaf N' on standard output. " + leafNote,
	},
	"grant new": {
		summary: "Create a canonical grant file, either from draft flags or from a JSON draft. " +
			"Business hours apply every day, including weekends.",
		output: "Returned value: the grant identifier, complete and alone on one line of standard output. " +
			"It is not a status message, so a script can capture it. The grant itself is written to -out.\n" +
			"With --json the identifier is printed as JSON.\n" +
			"Standard error warns if the test window has already ended.",
	},
	"grant sign": {
		summary: "Sign a canonical grant, writing a detached signature file.",
		output: "Final outcome: 'grant signed' on standard output. The signature is written to -out.\n" +
			"With --json the signer key identifier is printed as JSON.\n" +
			"Standard error warns if the test window has already ended.",
	},
	"grant issue": {
		summary: "Record a signed grant in the log and write its bundle file. A grant whose test " +
			"window has already ended is refused, unless it is already recorded.",
		output: "Final outcome: 'grant issued at leaf N' on standard output, printed only after the " +
			"log entry and the bundle file both exist. " + leafNote + "\n" +
			"Partial result: if the grant is recorded but the bundle file cannot be written, " +
			"standard output stays empty, standard error says 'grant recorded; rerun grant issue with " +
			"the same inputs and an unused output path', and the exit status is 2. Running it again " +
			"with the same inputs reuses the recorded entry.",
	},
	"grant revoke": {
		summary: "Revoke an issued grant, signed by an active signer key. The database must already exist.",
		output:  "Final outcome: 'grant revoked at leaf N' on standard output. " + leafNote,
	},
	"bundle verify": {
		summary: "Verify a grant bundle and report whether it authorises a target and activity.",
		output:  fmt.Sprintf(verifyOutput, verdictWords),
	},
	"log checkpoint": {
		summary: "Sign a checkpoint of the log, reusing the latest one if the log has not grown. " +
			"The database must already exist.",
		output: "Without -out, the signed checkpoint itself is printed on standard output. It has several lines.\n" +
			"With -out, the checkpoint is written to the file and standard output carries only the " +
			"summary 'checkpoint saved at size N', where N is the tree size.\n" +
			"With --json the size and the checkpoint text are printed as JSON in both cases.",
	},
	"log prove": {
		summary: "Produce an inclusion proof (-index) or a consistency proof (-from) for the log. " +
			"Give exactly one of -index and -from.",
		output: "The proof is always printed in full on standard output, as one line of JSON.\n" +
			"With -out the same proof is also written to the file; nothing on standard output is " +
			"shortened or replaced by a summary.",
	},
	"log verify-consistency": {
		summary: "Check that a newer signed checkpoint extends an older one, using a consistency proof.",
		output: "Final outcome: the word valid or invalid on standard output. The exit status is 0 for valid " +
			"and 1 for invalid. Status 2 means the check could not run: the reason is on standard error.\n" +
			"With --json the word is printed as JSON.",
	},
	"pdf build": {
		synopsis: "[BUNDLE] [flags]",
		summary:  "Build a PDF that carries a bundle. BUNDLE, if given, must come first and replaces -bundle.",
		output: "Final outcome: 'PDF built' on standard output. The PDF is written to -out.\n" +
			"With --json the attachment name is printed as JSON.",
	},
	"pdf extract": {
		synopsis: "[FILE] [flags]",
		summary:  "Extract the bundle carried by a PDF. FILE, if given, must come first and replaces -pdf.",
		output: "Final outcome: 'Bundle extracted' on standard output. The bundle is written to -out.\n" +
			"With --json the attachment name is printed as JSON.",
	},
	"pdf verify": {
		synopsis: "[FILE] [flags]",
		summary: "Verify the bundle carried by a PDF and report whether it authorises a target. " +
			"FILE, if given, must come first and replaces -pdf. The PDF text is not trusted; only the bundle is checked.",
		output: fmt.Sprintf(verifyOutput, verdictWords),
	},
	"monitor follow": {
		summary: "Follow a public transparency log, verify each checkpoint and report the registrations of the " +
			"watched domains, and every key and grant event of the organisations behind them.",
		output: "Each event is one line on standard output, with five fields separated by single spaces:\n" +
			"  index type organisation identity time\n" +
			"index is the leaf number. type is org.register, key.add, key.revoke, grant.issue or grant.revoke. " +
			"identity is the signer key identifier for key events, or the full 64-character grant digest " +
			"in hex for grant events. time is the enrolment, issue or revocation time, printed as " +
			"recorded in the entry in RFC 3339 (normally UTC), for example 2026-12-18T09:30:00Z. Fractional seconds appear only when they are not zero.\n" +
			"The line of a registration has its domains, separated by commas, as identity and - as time.\n" +
			"A line can be longer than your terminal. A wrapped line is still one event: each new event " +
			"starts on a new line with its own index. Identifiers are never shortened.\n" +
			"Quiet periods print nothing: no output means there are no new events, not that polling " +
			"has stopped. Standard error reports temporary problems, such as an unreachable server, " +
			"after which polling continues. It also reports each conflicting registration, the first " +
			"checkpoint accepted without an earlier one to compare, and after the first complete pass " +
			"the verified size, the checkpoint time and the organisations found.\n" +
			"Ctrl-C stops the command quietly with exit status 0. Progress is kept in the state file, " +
			"so the next run continues from the saved position. With -once the command ends by itself " +
			"after one checkpoint. If the log fails verification, standard error says INCONSISTENT LOG " +
			"and the exit status is 1. With -once it is also 1 after a conflicting registration, and 3 " +
			"when the log has no registration for the selector. Other errors exit with 2.\n" +
			"With -webhook, events are delivered there and nothing is printed on standard output. " +
			"With --json each event is one line of JSON.",
	},
	"anchor witness": {
		summary: "Ask witnesses to cosign a checkpoint and store the cosignatures in the database.",
		output: "Final outcome: 'N witness cosignature(s) attached' on standard output, where N is the " +
			"number of cosignatures attached. The text '(s)' is printed literally. If too few witnesses " +
			"cosign, standard output stays empty and standard error gives the reason.\n" +
			"With --json the count is printed as JSON.",
	},
	"anchor timestamp": {
		summary: "Timestamp the latest checkpoint with OpenTimestamps calendars and confirm it against Bitcoin.",
		output: "Without -follow the command prints one line on standard output and exits with 0:\n" +
			"  Pending: 'timestamp proof pending'. The proof is saved but Bitcoin has not confirmed it " +
			"yet. Run the command again later. A failed calendar is reported on standard error.\n" +
			"  Final outcome: 'Bitcoin timestamp proof verified and stored'.\n" +
			"With --json the line is {\"status\":\"pending\"} or {\"status\":\"confirmed\"}.\n" +
			"With -follow standard output stays empty. Retries and problems are reported on standard " +
			"error. Ctrl-C stops the command quietly with exit status 0.",
	},
	"anchor verify": {
		summary: "Check witness cosignatures and a Bitcoin timestamp on a checkpoint. " +
			"Give -bundle or -db, and a witness quorum, a Bitcoin header or an explorer.",
		output: "Final outcome, on the first line of standard output:\n" +
			"  'witness quorum verified' when only witnesses were checked.\n" +
			"  'Bitcoin timestamp verified at height H (TIME)' when a Bitcoin source was used, with TIME " +
			"in RFC 3339.\n" +
			"The lines after it name each check: the log signature, the witnesses, Bitcoin with the delay " +
			"since the checkpoint, the checkpoint time and the grant. A check that did not run is " +
			"'not checked'. The grant is never checked here; use 'scopex bundle verify'.\n" +
			"A failed check prints nothing on standard output; standard error gives the reason and the " +
			"exit status is 2.\n" +
			"With --json the result is printed as JSON.",
	},
}

const keygenOutput = "Final outcome: 'key generated' on standard output. The private key is written to " +
	"-private with owner-only permissions and the public key to -public. The private key is never " +
	"printed.\n" +
	"With --json the key kind and the public key are printed as JSON." + windowsNote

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
