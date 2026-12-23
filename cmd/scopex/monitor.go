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
