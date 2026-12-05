package main

import (
	"context"
	"errors"
	"fmt"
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
	server := f.String("server", "", "public log base URL")
	orgID := f.String("org-id", "", "organisation ID to monitor")
	domain := f.String("domain", "", "organisation registration domain to monitor")
	origin := f.String("origin", "", "expected origin (defaults to the pinned log key name)")
	key := f.String("log-public-key", "", "independently obtained signed-note log verifier key")
	state := f.String("state", "scopex-monitor.json", "monitor state file")
	webhook := f.String("webhook", "", "optional HTTP endpoint for event delivery")
	once := f.Bool("once", false, "verify one checkpoint and exit")
	interval := f.Duration("interval", time.Minute, "time between polling attempts")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	printEvent := func(_ context.Context, event monitor.Event) error {
		entry := event.Entry
		identity, at := entry.KeyID, entry.AddedAt
		switch entry.Type {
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
		Server: *server, OrgID: *orgID, Domain: *domain, Origin: *origin, LogPublicKey: *key, StatePath: *state,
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
	default:
		return 0, err
	}
}
