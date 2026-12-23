package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/monitor"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// legacyMonitorState was the default state file of every run, whatever it watched.
const legacyMonitorState = "scopex-monitor.json"

func init() {
	extraCommands["monitor follow"] = func(c *command) handler { return c.monitorFollow }
}

// webhookURL reads a URL that can hold a secret, so the file must be private.
func webhookURL(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return "", errors.New("the webhook file must be a regular file that only its owner can access, for example with mode 0600")
	}
	raw, err := readFile(path, monitor.MaxEndpointBytes+2)
	return strings.TrimSpace(string(raw)), err
}

func (c *command) monitorFollow(ctx context.Context, args []string) (int, error) {
	f := flags("monitor follow")
	server := f.String("server", "", "Public log base `URL`.")
	orgID := f.String("org-id", "", "Organisation `ID` to monitor. Without -domain, the domains of its own registration are watched too.")
	var domains, witnessKeys, origins stringsFlag
	f.Var(&domains, "domain", "Domain `name` to monitor. Reports each registration of it, of a parent or of a subdomain. Repeatable, also with -org-id.")
	origin := f.String("origin", "", descPinnedOrig)
	key := f.String("log-public-key", "", descPinnedKey)
	state := f.String("state", "", "Monitor state `file`, which keeps progress between runs. A run locks it with a second file, FILE.lock. "+
		"Default: scopex-monitor-ID.json in the current folder, where ID depends on the log key, the selector and the webhook. Its name is then printed on standard error.")
	webhook := f.String("webhook", "", "HTTP `URL` that receives events, alarms and heartbeats instead of standard output. Default: none. "+
		"Other users of this computer can read it in the process list, so use -webhook-file if it holds a secret.")
	webhookFile := f.String("webhook-file", "", "Private `file` with the webhook URL, instead of -webhook.")
	heartbeat := f.Duration("heartbeat", 0, "Send a heartbeat to the webhook after a complete check, at most once in this time, such as 1h. With -once, each complete run sends one. Default: none.")
	f.Var(&witnessKeys, "witness-key", "Trusted C2SP witness verifier `key`. Repeatable. Default: none, so witnesses are not checked.")
	quorum := f.Int("witness-quorum", 0, "Number of witnesses that must have cosigned. Default: every -witness-key given.")
	grace := f.Duration("witness-grace", monitor.DefaultWitnessGrace, "Time that witnesses have to cosign a checkpoint after the monitor first saw it. Default: 15 minutes.")
	rpID := f.String("rp-id", "", "Trusted WebAuthn relying party `ID`, to check grant revocations signed with a passkey. Default: they are reported unchecked.")
	f.Var(&origins, "allowed-origin", descOrigins+" Needed with -rp-id.")
	once := f.Bool("once", false, "Verify the latest checkpoint, report any new events and exit. Exit status 1 also means a suspicious event, and 3 that no registration was found.")
	interval := f.Duration("interval", time.Minute, "Time between polling attempts, such as 30s. Default: 1 minute. Ignored with -once.")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	// An unset shell variable must not turn webhook delivery off unnoticed.
	if err := refuseEmpty(f, ""); err != nil {
		return 0, err
	}
	if *webhook != "" && *webhookFile != "" {
		return 0, flagError(f, "webhook-file", "cannot be combined with -webhook")
	}
	hooked := *webhook != "" || *webhookFile != ""
	if *heartbeat < 0 {
		return 0, flagError(f, "heartbeat", "must not be negative")
	}
	if *heartbeat > 0 && !hooked {
		return 0, flagError(f, "heartbeat", "needs -webhook or -webhook-file")
	}
	if *grace <= 0 {
		return 0, flagError(f, "witness-grace", "must be positive")
	}

	config := monitor.Config{
		Server: *server, OrgID: *orgID, Domains: domains, Origin: *origin, LogPublicKey: *key, StatePath: *state,
		Witnesses: cosign.Policy{Keys: witnessKeys, Require: *quorum}, WitnessGrace: *grace,
		WebAuthn: sig.WebAuthnPolicy{RPID: *rpID, Origins: origins},
		Notify:   func(line string) { fmt.Fprintln(c.err, line) },
	}
	sink, delivery := monitor.Sink(c.printEvent), "output"
	if hooked {
		target := *webhook
		delivery = "webhook " + target
		if *webhookFile != "" {
			var err error
			if target, err = webhookURL(*webhookFile); err != nil {
				return 0, err
			}
			// Name the file instead of its content, which can be a changing secret.
			path, err := filepath.Abs(*webhookFile)
			if err != nil {
				return 0, errors.New("could not resolve the path of the webhook file")
			}
			delivery = "webhook file " + path
		}
		hook, err := monitor.Webhook(target)
		if err != nil {
			return 0, err
		}
		sink, config.Alarm = hook.Event, hook.Alarm
		if *heartbeat > 0 {
			config.Heartbeat, config.HeartbeatEvery = hook.Heartbeat, *heartbeat
		}
	}
	if config.StatePath == "" {
		if !available(legacyMonitorState) {
			return 0, fmt.Errorf("%s holds the progress of an earlier version, which used this name for every run; "+
				"continue from it with -state %[1]s, or move it away to start without a saved checkpoint", legacyMonitorState)
		}
		var err error
		if config.StatePath, err = monitor.DefaultStateName(config, delivery); err != nil {
			return 0, err
		}
		fmt.Fprintf(c.err, "state file: %s\n", config.StatePath)
	}
	watcher, err := monitor.Open(config, sink)
	if err != nil {
		return 0, err
	}
	defer watcher.Close()
	if len(witnessKeys) == 0 {
		fmt.Fprintln(c.err, "witnesses are not checked: without -witness-key, a log that shows this monitor a history of its own goes unnoticed")
	}
	if *once {
		err = watcher.Once(ctx)
	} else {
		err = watcher.Follow(ctx, *interval, func(err error) { fmt.Fprintln(c.err, err) })
	}
	switch {
	case errors.Is(err, monitor.ErrInconsistent), errors.Is(err, monitor.ErrWithheld), errors.Is(err, monitor.ErrUnwitnessed):
		fmt.Fprintln(c.err, err)
		return 1, nil
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		return 0, nil
	case err != nil && !(*once && watcher.Flagged()):
		return 0, err
	case err != nil:
		// The event will not be delivered again, so its exit status goes first.
		fmt.Fprintln(c.err, err)
		return 1, nil
	case watcher.Flagged():
		return 1, nil
	case !watcher.Found():
		return 3, nil
	}
	return 0, nil
}

func (c *command) printEvent(_ context.Context, event monitor.Event) error {
	entry := event.Entry
	identity, at := entry.KeyID, entry.AddedAt
	switch entry.Type {
	case tlog.OrgRegister:
		// A registration has domains instead of a key or digest, and no time.
		identity = strings.Join(entry.Domains, ",")
	case tlog.KeyRevoke:
		at = entry.RevokedAt
	case tlog.GrantIssue:
		identity, at = fmt.Sprintf("%x", entry.GrantDigest), entry.IssuedAt
	case tlog.GrantRevoke:
		identity, at = fmt.Sprintf("%x", entry.GrantDigest), entry.RevokedAt
	}
	recorded := "-"
	if entry.Type != tlog.OrgRegister {
		recorded = at.Format(time.RFC3339Nano)
	}
	return c.output(event, fmt.Sprintf("%d %s %s %s %s %s", event.Index, entry.Type, entry.OrgID, identity,
		recorded, event.CoveredBy.Time.Format(time.RFC3339Nano)))
}

func init() {
	addHelp(map[string]cmdHelp{
		"monitor follow": {
			summary: "Follow a public transparency log, verify each checkpoint and report the registrations of the " +
				"watched domains, and every key and grant event of the organisations behind them.",
			output: "Each event is one line on standard output, with six fields separated by single spaces:\n" +
				"  index type organisation identity time covered\n" +
				"index is the leaf number. type is org.register, key.add, key.revoke, grant.issue or grant.revoke. " +
				"identity is the signer key identifier for key events, or the full 64-character grant digest " +
				"in hex for grant events. time is the enrolment, issue or revocation time, printed as " +
				"recorded in the entry in RFC 3339 (normally UTC), for example 2026-12-18T09:30:00Z. Fractional seconds appear only when they are not zero. " +
				"For grant.issue it is when the text of the grant was fixed, which can be days before it was signed and published. " +
				"covered is the time of the first checkpoint seen by this monitor that covers the entry: the entry was in the log by then.\n" +
				"The line of a registration has its domains, separated by commas, as identity and - as time.\n" +
				"A line can be longer than your terminal. A wrapped line is still one event: each new event " +
				"starts on a new line with its own index. Identifiers are never shortened.\n" +
				"Quiet periods print nothing: no output means there are no new events, not that polling " +
				"has stopped. Standard error reports temporary problems, such as an unreachable server " +
				"or a proxy that answers for it, after which polling continues. It also reports each suspicious event, the first " +
				"checkpoint accepted without an earlier one to compare, the position while a long log is read, and after the first complete pass " +
				"the verified size, the checkpoint time and the organisations found.\n" +
				"An event is suspicious if it is a conflicting registration, a grant revocation whose signature " +
				"does not verify or whose key the log does not hold, or a second grant.issue for the same grant.\n" +
				"Ctrl-C stops the command quietly with exit status 0. Progress is kept in the state file, " +
				"so the next run continues from the saved position. With -once the command ends by itself " +
				"after a complete check.\n" +
				"If the log fails verification, standard error says INCONSISTENT LOG and the exit status is 1. " +
				"It says EVIDENCE WITHHELD, also with status 1, if the server keeps refusing a leaf or proof that its own checkpoint " +
				"commits to: every request for it failed over half a minute or more while the checkpoint was still served, or three checks in a row ended there. " +
				"It says WITNESS QUORUM MISSING if a checkpoint was not cosigned within -witness-grace; that ends only a run with -once, with status 1. " +
				"With -once the status is also 1 after a suspicious event, and 3 " +
				"when the log has no registration for the selector. Other errors exit with 2.\n" +
				"With -webhook or -webhook-file, each message is one POST of a JSON object there and nothing is printed on standard output. " +
				"Its kind is one of these:\n" +
				"  entry: an event, with origin, index, entry and covered_by (size and time). problems lists what makes it suspicious.\n" +
				"  alarm: a failure, with origin, alarm, message, time and verified_size. It is sent before a failure ends the command, and tried again later if the webhook is down. alarm is " +
				"inconsistent_log, evidence_withheld, witness_quorum_missing, log_unavailable (no complete check for 30 minutes), " +
				"check_failed (the same, but the server gives unusable answers) or monitor_stopped.\n" +
				"  heartbeat: a complete check, with origin, time, verified_size, checkpoint_time and witnessed_size, only with -heartbeat.\n" +
				"With --json each event is one line of JSON, in the form of an entry.",
		},
	})
}
