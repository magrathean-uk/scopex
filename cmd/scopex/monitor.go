package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/monitor"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func init() {
	extraCommands["monitor follow"] = func(c *command) handler { return c.monitorFollow }
	// The one-word registration is used by dispatchers that accept noun-only
	// commands. The existing two-word hook also exposes monitor follow.
	extraCommands["monitor"] = func(c *command) handler { return c.monitorFollow }
}

func (c *command) monitorFollow(ctx context.Context, args []string) (int, error) {
	f := flags("monitor follow")
	server := f.String("server", "", "Public log base `URL`.")
	orgID := f.String("org-id", "", "Organisation `ID` to monitor. Without -domain, the domains of its own registration are watched too.")
	var domains stringsFlag
	f.Var(&domains, "domain", "Domain `name` to monitor. Reports each registration of it, of a parent or of a subdomain. Repeatable, also with -org-id.")
	origin := f.String("origin", "", descPinnedOrig)
	key := f.String("log-public-key", "", descPinnedKey)
	state := f.String("state", "scopex-monitor.json", "Monitor state `file`, which keeps progress between runs. Default: scopex-monitor.json.")
	webhook := f.String("webhook", "", "HTTP `URL` that receives events instead of standard output. Default: none.")
	once := f.Bool("once", false, "Verify one checkpoint, report any new events and exit. Exit status 1 also means a conflicting registration, and 3 that no registration was found.")
	interval := f.Duration("interval", time.Minute, "Time between polling attempts, such as 30s. Default: 1 minute. Ignored with -once.")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	printEvent := func(_ context.Context, event monitor.Event) error {
		entry := event.Entry
		identity, at := entry.KeyID, entry.AddedAt
		switch entry.Type {
		case tlog.OrgRegister:
			// A registration has domains instead of a key or digest, and no time.
			return c.output(event, fmt.Sprintf("%d %s %s %s -", event.Index, entry.Type, entry.OrgID, strings.Join(entry.Domains, ",")))
		case tlog.KeyRevoke:
			at = entry.RevokedAt
		case tlog.GrantIssue:
			identity, at = fmt.Sprintf("%x", entry.GrantDigest), entry.IssuedAt
		case tlog.GrantRevoke:
			identity, at = fmt.Sprintf("%x", entry.GrantDigest), entry.RevokedAt
		}
		return c.output(event, fmt.Sprintf("%d %s %s %s %s", event.Index, entry.Type, entry.OrgID, identity, at.Format(time.RFC3339Nano)))
	}
	var sink monitor.Sink = printEvent
	if *webhook != "" {
		var err error
		sink, err = monitor.Webhook(*webhook)
		if err != nil {
			return 0, err
		}
	}
	watcher, err := monitor.Open(monitor.Config{
		Server: *server, OrgID: *orgID, Domains: domains, Origin: *origin, LogPublicKey: *key, StatePath: *state,
		Notify: func(line string) { fmt.Fprintln(c.err, line) },
	}, sink)
	if err != nil {
		return 0, err
	}
	if *once {
		err = watcher.Poll(ctx)
	} else {
		err = watcher.Follow(ctx, *interval, func(err error) { fmt.Fprintln(c.err, err) })
	}
	switch {
	case errors.Is(err, monitor.ErrInconsistent):
		fmt.Fprintln(c.err, err)
		return 1, nil
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		return 0, nil
	case err != nil && !(*once && watcher.Conflict()):
		return 0, err
	case err != nil:
		// The event will not be delivered again, so its exit status goes first.
		fmt.Fprintln(c.err, err)
		return 1, nil
	case watcher.Conflict():
		return 1, nil
	case !watcher.Found():
		return 3, nil
	}
	return 0, nil
}

func init() {
	addHelp(map[string]cmdHelp{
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
	})
}
