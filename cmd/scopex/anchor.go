package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func init() {
	extraCommands["anchor witness"] = func(c *command) handler { return c.anchorWitness }
	extraCommands["anchor timestamp"] = func(c *command) handler { return c.anchorTimestamp }
	extraCommands["anchor verify"] = func(c *command) handler { return c.anchorVerify }
}

func (c *command) anchorWitness(ctx context.Context, args []string) (int, error) {
	f := flags("anchor witness")
	db := f.String("db", localDatabase, "existing log database")
	size := f.Int64("size", -1, "checkpoint size (defaults to latest)")
	require := f.Int("require", 1, "number of configured witness keys required")
	var remotes stringsFlag
	f.Var(&remotes, "witness", "submission URL=verifier-key (repeatable)")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	var endpoints []anchor.WitnessEndpoint
	for _, remote := range remotes {
		u, key, ok := strings.Cut(remote, "=")
		if !ok || u == "" || key == "" {
			return 0, errors.New("witness must be submission URL=verifier-key")
		}
		endpoints = append(endpoints, anchor.WitnessEndpoint{URL: u, VerifierKey: key})
	}
	s, err := openExisting(ctx, *db)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	client, err := anchor.NewWitnessClient(endpoints, *require, anchor.StoreConsistency(s))
	if err != nil {
		return 0, err
	}
	cp, err := anchoringCheckpoint(ctx, s, *size)
	if err != nil {
		return 0, err
	}
	extras, err := anchor.AttachCosignatures(ctx, s, cp, client)
	if err != nil {
		return 0, err
	}
	count := len(extras.Cosignatures)
	return 0, c.output(map[string]int{"cosignatures": count}, fmt.Sprintf("%d witness cosignature(s) attached", count))
}

func anchoringCheckpoint(ctx context.Context, s store.Store, size int64) (cp store.Checkpoint, err error) {
	if size < -1 || size > tlog.MaxTreeSize {
		return cp, errors.New("invalid checkpoint size")
	}
	err = s.View(ctx, func(r store.Reader) error {
		if size == -1 {
			cp, err = r.LatestCheckpoint()
		} else {
			cp, err = r.Checkpoint(size)
		}
		return err
	})
	return cp, err
}

func (c *command) anchorTimestamp(ctx context.Context, args []string) (int, error) {
	f := flags("anchor timestamp")
	db := f.String("db", localDatabase, "existing log database")
	progress := f.String("progress", "", "anchor progress path (defaults to database path plus .anchor-state.json)")
	explorerURL := f.String("explorer", "", "trusted Esplora-compatible Bitcoin API base URL")
	follow := f.Bool("follow", false, "keep timestamping new checkpoints")
	interval := f.Duration("interval", time.Hour, "interval after a successful anchor")
	retry := f.Duration("retry", time.Minute, "initial retry delay")
	retryMax := f.Duration("retry-max", time.Hour, "maximum retry delay")
	var calendars, aliases stringsFlag
	f.Var(&calendars, "calendar", "calendar submission and lookup base URL (repeatable)")
	f.Var(&aliases, "calendar-alias", "additional calendar lookup base URL (repeatable)")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	headers, err := anchor.NewExplorerHeaders(*explorerURL)
	if err != nil {
		return 0, err
	}
	if len(calendars) == 0 {
		calendars = anchor.DefaultCalendars()
	}
	client, err := anchor.NewTimestampClient(calendars, aliases, anchor.HTTPCalendars{})
	if err != nil {
		return 0, err
	}
	if *progress == "" {
		*progress = *db + ".anchor-state.json"
	}
	s, err := openExisting(ctx, *db)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	config := anchor.AnchorConfig{
		Timestamps: client, Headers: headers, ProgressPath: *progress,
		Interval: *interval, RetryMin: *retry, RetryMax: *retryMax,
		Report: func(err error) { fmt.Fprintln(c.err, err) },
	}
	if *follow {
		err := anchor.RunAnchorer(ctx, s, anchor.WallClock{}, config)
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return 0, nil
		}
		return 0, err
	}
	err = anchor.AnchorOnce(ctx, s, config)
	if errors.Is(err, anchor.ErrTimestampPending) {
		return 0, c.output(map[string]string{"status": "pending"}, "timestamp proof pending")
	}
	if err != nil {
		return 0, err
	}
	return 0, c.output(map[string]string{"status": "confirmed"}, "Bitcoin timestamp proof verified and stored")
}

type localHeader struct {
	height uint32
	value  anchor.BitcoinHeader
}

func (h localHeader) Header(_ context.Context, height uint32) (anchor.BitcoinHeader, error) {
	if h.height != height {
		return anchor.BitcoinHeader{}, errors.New("no supplied header for this height")
	}
	return h.value, nil
}

func (c *command) anchorVerify(ctx context.Context, args []string) (int, error) {
	f := flags("anchor verify")
	bundlePath := f.String("bundle", "", "bundle containing checkpoint evidence")
	db := f.String("db", "", "inspect evidence in an existing log database")
	size := f.Int64("size", -1, "local checkpoint size (defaults to latest)")
	logKey := f.String("log-public-key", "", "independently obtained signed-note log verifier key")
	origin := f.String("origin", "", "expected log origin (defaults to the pinned log key name)")
	require := f.Int("require", 0, "number of configured witness keys required")
	height := f.Int64("height", -1, "height of the supplied offline Bitcoin header")
	headerPath := f.String("header", "", "file containing the trusted raw Bitcoin header in hex")
	explorerURL := f.String("explorer", "", "optional trusted Esplora-compatible API base URL")
	var keys stringsFlag
	f.Var(&keys, "witness-key", "trusted C2SP witness verifier key (repeatable)")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	if (*db == "") == (*bundlePath == "") || (*bundlePath != "" && *size != -1) {
		return 0, errors.New("use --bundle or --db (and optional --size)")
	}
	if (*headerPath == "") != (*height == -1) || *height < -1 || *height > 1<<32-1 ||
		(*headerPath != "" && *explorerURL != "") {
		return 0, errors.New("supply a header with its Bitcoin height, or an explorer URL")
	}
	if *require == 0 && len(keys) != 0 {
		*require = len(keys)
	}
	if *require == 0 && *headerPath == "" && *explorerURL == "" {
		return 0, errors.New("configure a witness quorum or Bitcoin header source")
	}
	if len(*logKey) > 512 {
		return 0, errors.New("invalid pinned log key")
	}
	verifier, err := note.NewVerifier(*logKey)
	if err != nil {
		return 0, errors.New("invalid pinned log key")
	}
	if *origin == "" {
		*origin = verifier.Name()
	}
	cp, err := loadAnchoringEvidence(ctx, *bundlePath, *db, *size)
	if err != nil {
		return 0, err
	}
	if _, err := tlog.VerifyCheckpoint(cp.Signed, *origin, *logKey); err != nil {
		return 0, err
	}
	if *require != 0 {
		if err := (anchor.WitnessPolicy{Require: *require, Keys: keys}).Verify(cp.Signed, cp.Extras.Cosignatures); err != nil {
			return 0, err
		}
	}
	var headers anchor.HeaderSource
	switch {
	case *headerPath != "":
		raw, err := statefile.Read(*headerPath, 176)
		if err != nil {
			return 0, err
		}
		header, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(header) != len(anchor.BitcoinHeader{}) {
			return 0, errors.New("invalid offline Bitcoin header")
		}
		headers = localHeader{uint32(*height), anchor.BitcoinHeader(header)}
	case *explorerURL != "":
		headers, err = anchor.NewExplorerHeaders(*explorerURL)
		if err != nil {
			return 0, err
		}
	}
	if headers != nil {
		result, err := anchor.VerifyTimestamp(ctx, cp.Extras.TimestampProof, canon.Sum(cp.Signed), headers)
		if err != nil {
			return 0, err
		}
		return 0, c.output(result, fmt.Sprintf("Bitcoin timestamp verified at height %d (%s)", result.Height, result.Time.Format(time.RFC3339)))
	}
	return 0, c.output(map[string]string{"status": "verified"}, "witness quorum verified")
}

func loadAnchoringEvidence(ctx context.Context, bundlePath, db string, size int64) (store.Checkpoint, error) {
	if bundlePath != "" {
		raw, err := statefile.Read(bundlePath, canon.MaxJSONBytes)
		if err != nil {
			return store.Checkpoint{}, err
		}
		b, err := bundle.Decode(raw)
		if err != nil {
			return store.Checkpoint{}, err
		}
		return store.Checkpoint{
			Signed: []byte(b.Checkpoint),
			Extras: tlog.Extras{Cosignatures: b.Cosignatures, TimestampProof: b.TimestampProof},
		}, nil
	}
	s, err := openExisting(ctx, db)
	if err != nil {
		return store.Checkpoint{}, err
	}
	defer s.Close()
	return anchoringCheckpoint(ctx, s, size)
}
