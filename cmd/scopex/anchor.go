package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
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
	cp, err := anchoringCheckpoint(ctx, s, *size)
	if err != nil {
		return 0, err
	}
	collected, err := anchor.AttachCosignatures(ctx, s, cp, client)
	if !errors.Is(err, anchor.ErrWitnessQuorum) { // That error names the failures itself.
		for _, failure := range collected.Failures {
			fmt.Fprintln(c.err, failure)
		}
	}
	if err != nil {
		return 0, err
	}
	count := len(collected.Cosignatures)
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
	confirmations := f.Uint("confirmations", anchor.DefaultConfirmations, descConfirmations)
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
	headers, err := explorerHeaders(*explorerURL, *confirmations)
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

const descConfirmations = "Least `number` of blocks on the explorer's chain from the attested one on, counting it. Default: 6."

func explorerHeaders(base string, confirmations uint) (*anchor.ExplorerHeaders, error) {
	if confirmations < 1 || confirmations > 1000 {
		return nil, errors.New("--confirmations must be between 1 and 1000")
	}
	headers, err := anchor.NewExplorerHeaders(base)
	if err != nil {
		return nil, err
	}
	headers.Confirmations = uint32(confirmations)
	return headers, nil
}

type localHeader struct {
	height uint32
	value  anchor.BitcoinHeader
}

func (h localHeader) Header(_ context.Context, height uint32) (anchor.BitcoinHeader, error) {
	if h.height != height {
		return anchor.BitcoinHeader{}, fmt.Errorf("the proof names block %d, but the supplied header is for block %d", height, h.height)
	}
	return h.value, nil
}

const (
	// blockTimeTolerance is how far Bitcoin allows a block time to be from real time.
	blockTimeTolerance = 2 * time.Hour
	// witnessClockTolerance is how far a witness's clock may be ahead of this one.
	witnessClockTolerance = 5 * time.Minute
)

// errEvidence means that the evidence was read and is not valid. Every other
// error of anchor verify means that the check could not run.
var errEvidence = errors.New("invalid evidence")

// anchorReport collects what anchor verify found, for text and JSON.
type anchorReport struct {
	Status         string               `json:"status"`
	Reason         string               `json:"reason,omitempty"`
	LogSignature   string               `json:"log_signature"`
	CheckpointTime time.Time            `json:"checkpoint_time,omitzero"`
	Witnesses      string               `json:"witnesses"`
	WitnessCount   int                  `json:"witness_count,omitempty"`
	WitnessTime    time.Time            `json:"witness_time,omitzero"`
	Cosignatures   []cosign.Cosignature `json:"witness_cosignatures,omitempty"`
	Bitcoin        string               `json:"bitcoin"`
	Height         *uint32              `json:"height,omitempty"`
	Time           time.Time            `json:"time,omitzero"`
	DelaySeconds   *int64               `json:"delay_seconds,omitempty"`
	Grant          string               `json:"grant"`
}

const (
	checkPassed = "verified"
	checkFailed = "failed"
	notChecked  = "not checked"
	grantNote   = "not checked, use 'scopex bundle verify'"
)

func (r anchorReport) text() string {
	var b strings.Builder
	switch {
	case r.Status != checkPassed:
		fmt.Fprintf(&b, "%s\nreason: %s\n", r.Status, r.Reason)
	case r.Height != nil:
		fmt.Fprintf(&b, "Bitcoin timestamp verified at height %d (%s)\n", *r.Height, r.Time.Format(time.RFC3339))
	default:
		b.WriteString("witness quorum verified\n")
	}
	fmt.Fprintf(&b, "log signature: %s\n", r.LogSignature)
	if r.WitnessCount > 0 {
		fmt.Fprintf(&b, "witnesses: %d %s, the quorum at %s\n", r.WitnessCount, r.Witnesses, r.WitnessTime.Format(time.RFC3339))
		for _, signed := range r.Cosignatures {
			fmt.Fprintf(&b, "  %s at %s\n", signed.Witness, signed.Time.Format(time.RFC3339))
		}
	} else {
		fmt.Fprintf(&b, "witnesses: %s\n", r.Witnesses)
	}
	if r.Height != nil {
		fmt.Fprintf(&b, "Bitcoin: %s, height %d at %s, delay %s\n", r.Bitcoin, *r.Height, r.Time.Format(time.RFC3339),
			time.Duration(*r.DelaySeconds)*time.Second)
	} else {
		fmt.Fprintf(&b, "Bitcoin: %s\n", r.Bitcoin)
	}
	if !r.CheckpointTime.IsZero() {
		fmt.Fprintf(&b, "checkpoint time: %s\n", r.CheckpointTime.Format(time.RFC3339))
	}
	return b.String() + "grant: " + r.Grant
}

func (c *command) anchorVerify(ctx context.Context, args []string) (int, error) {
	f := flags("anchor verify")
	bundlePath := f.String("bundle", "", "Bundle `file` containing the checkpoint evidence. Use this or -db.")
	db := f.String("db", "", "Existing log database `file` holding the evidence. Use this or -bundle.")
	size := f.Int64("size", -1, "Checkpoint `size` in the database. Default: the latest. Only with -db.")
	logKey := f.String("log-public-key", "", descPinnedKey)
	origin := f.String("origin", "", descPinnedOrig)
	require := f.Int("require", 0, "Number of witnesses that must cosign. Default: every -witness-key given; with none, witnesses are not checked.")
	maxWitnessAge := f.Duration("max-witness-age", -1, "Longest accepted `time` since the witness quorum cosigned, such as 24h, by the witnesses' own clocks. Needs -witness-key. Default: no limit.")
	height := f.Int64("height", -1, "Bitcoin block `number` of the -header. Needed with -header, otherwise not allowed.")
	headerPath := f.String("header", "", "Trusted raw Bitcoin header `file`, in hex. Needs -height.")
	explorerURL := f.String("explorer", "", "Trusted Esplora-compatible API base `URL`, instead of -header. Default: none.")
	confirmations := f.Uint("confirmations", anchor.DefaultConfirmations, descConfirmations+" Only with -explorer.")
	maxDelay := f.Duration("max-delay", -1, "Longest accepted `time` from the checkpoint to the Bitcoin block, such as 24h. Needs -header or -explorer. Default: no limit.")
	var keys stringsFlag
	f.Var(&keys, "witness-key", "Trusted C2SP witness verifier `key`. Repeatable.")
	if err := c.parse(f, args); err != nil {
		return 0, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 0, err
	}
	set := make(map[string]bool)
	f.Visit(func(given *flag.Flag) { set[given.Name] = true })
	if (*db == "") == (*bundlePath == "") || (*bundlePath != "" && *size != -1) {
		return 0, errors.New("use --bundle or --db (and optional --size)")
	}
	if (*headerPath == "") != (*height == -1) || *height < -1 || *height > 1<<32-1 ||
		(*headerPath != "" && *explorerURL != "") {
		return 0, errors.New("supply a header with its Bitcoin height, or an explorer URL")
	}
	if set["confirmations"] && *explorerURL == "" {
		return 0, errors.New("--confirmations needs --explorer")
	}
	if len(keys) == 0 && *require == 0 && *headerPath == "" && *explorerURL == "" {
		return 0, errors.New("configure a witness quorum or Bitcoin header source")
	}
	if set["max-delay"] && (*maxDelay < 0 || (*headerPath == "" && *explorerURL == "")) {
		return 0, errors.New("--max-delay needs a time that is not negative, and a Bitcoin header source")
	}
	if set["max-witness-age"] && (*maxWitnessAge < 0 || len(keys) == 0) {
		return 0, errors.New("--max-witness-age needs a time that is not negative, and at least one --witness-key")
	}
	verifier, err := anchor.ParseLogKey(*logKey)
	if err != nil {
		return 0, err
	}
	if *origin != "" && *origin != verifier.Name() {
		return 0, errors.New("--origin differs from the name of the log public key")
	}
	var policy *cosign.Policy
	if len(keys) != 0 || *require != 0 {
		policy = &cosign.Policy{Keys: keys, Require: *require}
		if _, err := policy.ParseKeys(); err != nil {
			return 0, err
		}
	}
	headers, err := headerSource(*headerPath, *height, *explorerURL, *confirmations)
	if err != nil {
		return 0, err
	}

	report := anchorReport{Status: checkPassed, LogSignature: notChecked, Witnesses: notChecked, Bitcoin: notChecked, Grant: grantNote}
	// fail ends with a result. A nil check means that no check got as far as running.
	fail := func(check *string, reason error) (int, error) {
		outcome := checkFailed
		report.Status, report.Reason = "invalid", reason.Error()
		if errors.Is(reason, anchor.ErrTimestampPending) {
			report.Status, outcome = "pending", "pending"
		}
		if check != nil {
			*check = outcome
		}
		return 1, c.output(report, report.text())
	}
	cp, err := loadAnchoringEvidence(ctx, *bundlePath, *db, *size)
	if errors.Is(err, errEvidence) {
		return fail(nil, err)
	}
	if err != nil {
		return 0, err
	}
	head, err := tlog.VerifyCheckpoint(cp.Signed, verifier.Name(), *logKey)
	if err != nil {
		return fail(&report.LogSignature, err)
	}
	report.LogSignature, report.CheckpointTime = checkPassed, head.Time
	if policy != nil {
		cosigned, err := policy.Verify(cp.Signed, cp.Extras.Cosignatures)
		if err != nil {
			return fail(&report.Witnesses, err)
		}
		report.Witnesses, report.WitnessCount = checkPassed, len(cosigned)
		report.Cosignatures, report.WitnessTime = cosigned, policy.QuorumTime(cosigned)
		age := time.Since(report.WitnessTime).Round(time.Second)
		switch {
		case !set["max-witness-age"]:
		case age > *maxWitnessAge:
			return fail(&report.Witnesses, fmt.Errorf("the witness quorum cosigned %s ago, more than --max-witness-age allows", age))
		case age < -witnessClockTolerance:
			return fail(&report.Witnesses, fmt.Errorf("the witness quorum cosigned %s in the future", -age))
		}
	}
	if headers != nil {
		if len(cp.Extras.TimestampProof) == 0 {
			return fail(&report.Bitcoin, errors.New("the checkpoint carries no timestamp proof"))
		}
		result, err := anchor.VerifyTimestamp(ctx, cp.Extras.TimestampProof, canon.Sum(cp.Signed), headers)
		switch {
		case err == nil:
		case ctx.Err() != nil || errors.Is(err, anchor.ErrHeaderSource) || errors.Is(err, context.DeadlineExceeded):
			return 0, err
		default:
			return fail(&report.Bitcoin, err)
		}
		delay := result.Time.Sub(head.Time)
		seconds := int64(delay / time.Second)
		report.Bitcoin, report.Height, report.Time, report.DelaySeconds = checkPassed, &result.Height, result.Time, &seconds
		if delay < -blockTimeTolerance {
			return fail(&report.Bitcoin, fmt.Errorf("the Bitcoin block is %s earlier than the checkpoint time", -delay))
		}
		if set["max-delay"] && delay > *maxDelay {
			return fail(&report.Bitcoin, fmt.Errorf("the Bitcoin block is %s later than the checkpoint time, more than --max-delay allows", delay))
		}
	}
	return 0, c.output(report, report.text())
}

// headerSource returns nil if neither a header nor an explorer is given.
func headerSource(path string, height int64, explorerURL string, confirmations uint) (anchor.HeaderSource, error) {
	switch {
	case path != "":
		raw, err := statefile.Read(path, 176)
		if err != nil {
			return nil, err
		}
		header, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(header) != len(anchor.BitcoinHeader{}) {
			return nil, errors.New("invalid offline Bitcoin header")
		}
		return localHeader{uint32(height), anchor.BitcoinHeader(header)}, nil
	case explorerURL != "":
		return explorerHeaders(explorerURL, confirmations)
	}
	return nil, nil
}

func loadAnchoringEvidence(ctx context.Context, bundlePath, db string, size int64) (store.Checkpoint, error) {
	if bundlePath != "" {
		raw, err := statefile.Read(bundlePath, canon.MaxJSONBytes)
		if err != nil {
			return store.Checkpoint{}, err
		}
		b, err := bundle.Decode(raw)
		if err != nil {
			return store.Checkpoint{}, fmt.Errorf("%w: %w", errEvidence, err)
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
				"yet, or not with enough confirmations. Run the command again later. A failed calendar is " +
				"reported on standard error. A proof still pending after a day is submitted once more, and " +
				"after seven days the command goes on with the latest checkpoint.\n" +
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
				"  'invalid' when a check failed.\n" +
				"  'pending' when Bitcoin has not confirmed the timestamp yet, or not with enough confirmations.\n" +
				"The lines after it give the reason, if a check failed, and name each check: the log signature, " +
				"the witnesses, Bitcoin with the delay since the checkpoint, the checkpoint time and the grant. " +
				"A check that did not run is 'not checked'. The grant is never checked here; use 'scopex bundle " +
				"verify'.\n" +
				"The time beside the witnesses is the latest one for which a whole quorum cosigned then or " +
				"later, by the witnesses' own clocks. The log chose the checkpoint time and can change it " +
				"without a new ML-DSA cosignature, so judge the age of the tree by the witness time.\n" +
				"The exit status is 0 when every configured check passed and 1 for 'invalid' and 'pending'. " +
				"Status 2 means that the check could not run, for example because of a bad flag, an unreadable " +
				"file or an unreachable explorer: the reason is on standard error and nothing is printed on " +
				"standard output.\n" +
				"With --json the result is printed as JSON. Its status is verified, invalid or pending.",
		},
	})
}
