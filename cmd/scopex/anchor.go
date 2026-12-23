package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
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
	db := f.String("db", localDatabase, descDBExisting)
	size := f.Int64("size", -1, "Checkpoint `size` to cosign. Default: the latest checkpoint.")
	require := f.Int("require", 1, "Number of witnesses that must cosign. Default: 1.")
	var remotes stringsFlag
	f.Var(&remotes, "witness", "Witness submission `URL=verifier-key`. Repeatable.")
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
	client.Report = func(err error) { fmt.Fprintln(c.err, err) }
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
	db := f.String("db", localDatabase, descDBExisting)
	progress := f.String("progress", "", "Anchor progress `file`. Default: the database path plus .anchor-state.json.")
	explorerURL := f.String("explorer", "", "Trusted Esplora-compatible Bitcoin API base `URL`.")
	follow := f.Bool("follow", false, "Keep timestamping new checkpoints until interrupted.")
	interval := f.Duration("interval", time.Hour, "Time to wait after a successful anchor. Default: 1 hour.")
	retry := f.Duration("retry", time.Minute, "Initial retry delay. Default: 1 minute.")
	retryMax := f.Duration("retry-max", time.Hour, "Maximum retry delay. Default: 1 hour.")
	var calendars, aliases stringsFlag
	f.Var(&calendars, "calendar", "Calendar submission and lookup base `URL`. Repeatable. Default: the built-in calendars.")
	f.Var(&aliases, "calendar-alias", "Additional calendar lookup base `URL`. Repeatable.")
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
		if errors.Is(err, anchor.ErrCalendar) {
			fmt.Fprintln(c.err, err)
		}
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

// blockTimeTolerance is how far Bitcoin allows a block time to be from real time.
const blockTimeTolerance = 2 * time.Hour

func (c *command) anchorVerify(ctx context.Context, args []string) (int, error) {
	f := flags("anchor verify")
	bundlePath := f.String("bundle", "", "Bundle `file` containing the checkpoint evidence. Use this or -db.")
	db := f.String("db", "", "Existing log database `file` holding the evidence. Use this or -bundle.")
	size := f.Int64("size", -1, "Checkpoint `size` in the database. Default: the latest. Only with -db.")
	logKey := f.String("log-public-key", "", descPinnedKey)
	origin := f.String("origin", "", descPinnedOrig)
	require := f.Int("require", 0, "Number of witnesses that must cosign. Default: every -witness-key given; with none, witnesses are not checked.")
	height := f.Int64("height", -1, "Bitcoin block `number` of the -header. Needed with -header, otherwise not allowed.")
	headerPath := f.String("header", "", "Trusted raw Bitcoin header `file`, in hex. Needs -height.")
	explorerURL := f.String("explorer", "", "Trusted Esplora-compatible API base `URL`, instead of -header. Default: none.")
	maxDelay := f.Duration("max-delay", -1, "Longest accepted `time` from the checkpoint to the Bitcoin block, such as 24h. Needs -header or -explorer. Default: no limit.")
	var keys stringsFlag
	f.Var(&keys, "witness-key", "Trusted C2SP witness verifier `key`. Repeatable.")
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
	delaySet := false
	f.Visit(func(set *flag.Flag) { delaySet = delaySet || set.Name == "max-delay" })
	if delaySet && (*maxDelay < 0 || (*headerPath == "" && *explorerURL == "")) {
		return 0, errors.New("--max-delay needs a time that is not negative, and a Bitcoin header source")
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
	head, err := tlog.VerifyCheckpoint(cp.Signed, *origin, *logKey)
	if err != nil {
		return 0, err
	}
	const notChecked = "not checked"
	const grantNote = "not checked, use 'scopex bundle verify'"
	report := map[string]any{"log_signature": "verified", "witnesses": notChecked, "bitcoin": notChecked,
		"checkpoint_time": head.Time, "grant": grantNote}
	witnesses, bitcoin := notChecked, notChecked
	if *require != 0 {
		count, err := (anchor.WitnessPolicy{Require: *require, Keys: keys}).Count(cp.Signed, cp.Extras.Cosignatures)
		if err != nil {
			return 0, err
		}
		report["witnesses"], report["witness_count"] = "verified", count
		witnesses = fmt.Sprintf("%d verified", count)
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
	outcome := "witness quorum verified"
	if headers != nil {
		result, err := anchor.VerifyTimestamp(ctx, cp.Extras.TimestampProof, canon.Sum(cp.Signed), headers)
		if err != nil {
			return 0, err
		}
		delay := result.Time.Sub(head.Time)
		if delay < -blockTimeTolerance {
			return 0, fmt.Errorf("the Bitcoin block is %s earlier than the checkpoint time", -delay)
		}
		if delaySet && delay > *maxDelay {
			return 0, fmt.Errorf("the Bitcoin block is %s later than the checkpoint time, more than --max-delay allows", delay)
		}
		report["bitcoin"], report["height"], report["time"] = "verified", result.Height, result.Time
		report["delay_seconds"] = int64(delay / time.Second)
		outcome = fmt.Sprintf("Bitcoin timestamp verified at height %d (%s)", result.Height, result.Time.Format(time.RFC3339))
		bitcoin = fmt.Sprintf("height %d at %s, delay %s", result.Height, result.Time.Format(time.RFC3339), delay)
	} else {
		report["status"] = "verified"
	}
	return 0, c.output(report, fmt.Sprintf("%s\nlog signature: verified\nwitnesses: %s\nBitcoin: %s\ncheckpoint time: %s\ngrant: %s",
		outcome, witnesses, bitcoin, head.Time.Format(time.RFC3339), grantNote))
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

func init() {
	addHelp(map[string]cmdHelp{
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
	})
}
