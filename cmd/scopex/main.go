// Command scopex issues and verifies grants using a local SQLite transparency log.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/version"
)

const localOrigin = "scopex-local"
const localDatabase = "scopex.sqlite"

const usage = `usage: scopex [--json] <command>
  keygen signer|tester|log
  org add
  key add|revoke|fingerprint|prove
  grant new|show|sign|issue|revoke|sign-revocation
  tester signup|join|draft|status|letter
  tester signup-request|prove
  bundle verify
  log checkpoint|prove|verify-consistency|verify-inclusion|audit
  pdf build|extract|verify
  monitor follow
  anchor witness|timestamp|verify
  demo

Run 'scopex <command> -h' for the flags and output of one command, for example
'scopex log prove -h'. --json may appear anywhere on the command line.
'scopex version' prints the version.
`

type command struct {
	json bool
	in   io.Reader // nil stands for no input
	out  io.Writer
	err  io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := command{in: os.Stdin, out: os.Stdout, err: os.Stderr}
	os.Exit(c.run(ctx, os.Args[1:]))
}

type handler func(*command, context.Context, []string) (int, error)

var commands map[string]handler

// The demo runs other commands, so assigning the table in its declaration
// would create an initialisation cycle.
func init() {
	commands = map[string]handler{
		"anchor timestamp":       (*command).anchorTimestamp,
		"anchor verify":          (*command).anchorVerify,
		"anchor witness":         (*command).anchorWitness,
		"bundle verify":          (*command).bundleVerify,
		"demo":                   (*command).demo,
		"grant issue":            (*command).grantIssue,
		"grant new":              (*command).grantNew,
		"grant revoke":           (*command).grantRevoke,
		"grant show":             (*command).grantShow,
		"grant sign":             (*command).grantSign,
		"grant sign-revocation":  (*command).grantSignRevocation,
		"key add":                (*command).keyAdd,
		"key fingerprint":        (*command).keyFingerprint,
		"key prove":              (*command).keyProve,
		"key revoke":             (*command).keyRevoke,
		"keygen log":             keygen("log"),
		"keygen signer":          keygen("signer"),
		"keygen tester":          keygen("tester"),
		"log audit":              (*command).logAudit,
		"log checkpoint":         (*command).logCheckpoint,
		"log prove":              (*command).logProve,
		"log verify-consistency": (*command).logVerifyConsistency,
		"log verify-inclusion":   (*command).logVerifyInclusion,
		"monitor follow":         (*command).monitorFollow,
		"org add":                (*command).orgAdd,
		"pdf build":              (*command).pdfBuild,
		"pdf extract":            (*command).pdfExtract,
		"pdf verify":             (*command).pdfVerify,
		"tester draft":           (*command).testerDraft,
		"tester join":            (*command).testerJoin,
		"tester letter":          (*command).testerLetter,
		"tester prove":           (*command).testerProve,
		"tester signup":          (*command).testerSignupOnline,
		"tester signup-request":  (*command).testerSignUp,
		"tester status":          (*command).testerStatus,
	}
}

func (c *command) run(ctx context.Context, args []string) int {
	parsed := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--json" {
			c.json = true
		} else {
			parsed = append(parsed, arg)
		}
	}
	for words := min(len(parsed), 2); words > 0; words-- {
		if run := commands[strings.Join(parsed[:words], " ")]; run != nil {
			code, err := run(c, ctx, parsed[words:])
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			if err != nil {
				fmt.Fprintln(c.err, err)
				return 2
			}
			return code
		}
	}
	if len(parsed) == 1 && (parsed[0] == "-h" || parsed[0] == "--help" || parsed[0] == "help") {
		fmt.Fprint(c.out, usage)
		return 0
	}
	if len(parsed) == 1 && (parsed[0] == "version" || parsed[0] == "--version") {
		if c.output(map[string]string{"version": version.String()}, version.String()) != nil {
			return 2
		}
		return 0
	}
	fmt.Fprint(c.err, usage)
	return 2
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

func (c *command) parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHelp(c.out, f)
			return err
		}
		return usageError(f, err)
	}
	if f.NArg() != 0 {
		return fmt.Errorf("scopex %s: unexpected argument; run 'scopex %s -h' for usage", f.Name(), f.Name())
	}
	return nil
}

func (c *command) output(value any, plain string) error {
	if c.json {
		data, err := canon.Marshal(value)
		if err != nil {
			return err
		}
		_, err = c.out.Write(append(data, '\n'))
		return err
	}
	_, err := fmt.Fprintln(c.out, plain)
	return err
}

type stringsFlag []string

func (s *stringsFlag) String() string { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func instant(raw string, fallback time.Time) (time.Time, error) {
	if raw == "" {
		if fallback.IsZero() {
			return time.Time{}, errors.New("time is required in RFC 3339 format")
		}
		return fallback.UTC(), nil
	}
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || at.IsZero() {
		return time.Time{}, errors.New("invalid RFC 3339 time")
	}
	return at.UTC(), nil
}

func readFile(path string, limit int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("required input file is missing")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open input file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("could not read input file within its size limit")
	}
	return data, nil
}

func available(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// goos and linkFile are variables so that tests can stand in for Windows and
// for a file system without hard links.
var (
	goos     = runtime.GOOS
	linkFile = os.Link
)

// cause returns the system's reason without the path, which the user typed.
func cause(err error) error {
	var path *os.PathError
	var link *os.LinkError
	switch {
	case errors.As(err, &path):
		return path.Err
	case errors.As(err, &link):
		return link.Err
	}
	return err
}

// checkOutput refuses an output flag that cannot work, before the command does
// anything that lasts. It creates and removes a file in the target folder,
// because a missing folder and an unused name look the same otherwise. A
// private key also needs a file system that keeps it private.
func checkOutput(f *flag.FlagSet, name, path string, private bool) error {
	if path == "" {
		return flagError(f, name, "is required")
	}
	if !available(path) {
		return flagError(f, name, "names a file that already exists or cannot be checked; choose an unused path")
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".scopex-*")
	if err != nil {
		return flagError(f, name, fmt.Sprintf("names a folder that takes no new file (%v); choose another", cause(err)))
	}
	defer os.Remove(probe.Name())
	defer probe.Close()
	if private && goos != "windows" {
		info, err := probe.Stat()
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			return flagError(f, name, "names a folder whose file system cannot keep a private key private; choose another")
		}
	}
	return nil
}

// sameOutput says whether two unused paths that passed checkOutput name one
// file. The folders can be links to each other, and only the file system knows
// whether two spellings, such as Proof and proof, are one name. So it is asked
// in an empty folder beside them. The paths are never cleaned, because that
// drops a ".." together with the link before it and so names another folder.
func sameOutput(a, b string) (bool, error) {
	dirA, nameA := filepath.Split(a)
	dirB, nameB := filepath.Split(b)
	dirA, dirB = cmp.Or(dirA, "."), cmp.Or(dirB, ".")
	folderA, errA := os.Stat(dirA)
	folderB, errB := os.Stat(dirB)
	if err := errors.Join(errA, errB); err != nil {
		return false, errors.New("could not compare the output paths")
	}
	if !os.SameFile(folderA, folderB) {
		return false, nil
	}
	probe, err := os.MkdirTemp(dirA, ".scopex-*")
	if err != nil {
		return false, fmt.Errorf("could not compare the output paths: %w", cause(err))
	}
	defer os.RemoveAll(probe)
	probe += string(filepath.Separator)
	if err := os.WriteFile(probe+nameA, nil, 0o600); err != nil {
		return false, fmt.Errorf("could not compare the output paths: %w", cause(err))
	}
	return !available(probe + nameB), nil
}

// writeFile publishes a complete file atomically, preserving an existing file.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if !available(path) {
		return errors.New("output path is missing or already exists")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".scopex-*")
	if err != nil {
		return fmt.Errorf("could not create output file: %w", cause(err))
	}
	defer os.Remove(f.Name())
	if err := fill(f, data, mode); err != nil {
		return err
	}
	err = linkFile(f.Name(), path)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return errors.New("output path already exists")
	}
	// FAT, exFAT and some network shares have no hard links. Creating the target
	// itself still never replaces a file, but it is not atomic.
	target, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("could not publish output file: %w", cause(err))
	}
	if err := fill(target, data, mode); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// fill writes data to a new file, syncs it and closes it in every case.
func fill(f *os.File, data []byte, mode os.FileMode) error {
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("could not set output permissions: %w", cause(err))
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("could not write output file: %w", cause(err))
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("could not sync output file: %w", cause(err))
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("could not close output file: %w", cause(err))
	}
	return nil
}

// openExisting opens a Scopex database that must be there already.
func openExisting(ctx context.Context, path string) (*store.SQLite, error) {
	db, err := store.OpenSQLite(ctx, path, store.Existing)
	if errors.Is(err, store.ErrNoDatabase) {
		return nil, noDatabase()
	}
	return db, err
}

func noDatabase() error {
	return fmt.Errorf("%w; without -db it is "+localDatabase+" in the folder you run this in, and 'scopex org add -create' starts a new log", store.ErrNoDatabase)
}

// appendLog runs one write transaction on a log. It holds the writer lease for
// as long as it takes, so that it never writes beside scopexd, and refuses a
// database that is older than what was signed from it. The change returns the
// checkpoint that covers it, or an empty one if it signed none.
func (c *command) appendLog(ctx context.Context, path string, mode store.Mode, change func(store.Writer) (store.Checkpoint, error)) error {
	signed := logsign.HighWaterFor(path)
	switch missing := available(path); {
	case mode == store.Existing && missing:
		// Taking the lease would leave its file in the wrong folder.
		return noDatabase()
	case mode == store.Create && !missing:
		return errors.New("the database already exists; leave out -create to add to its log")
	case mode == store.Create && !available(signed.Path):
		return errors.New("the record of an earlier log (a file ending in .head) lies where the new database would go; " +
			"restore that log's database or choose another path")
	}
	release, err := store.Lease(ctx, path)
	if errors.Is(err, store.ErrLeased) {
		return fmt.Errorf("%w; scopexd holds its database for as long as it runs", err)
	}
	if err != nil {
		return err
	}
	defer release()
	db, err := store.OpenSQLite(ctx, path, mode)
	if err != nil {
		return err
	}
	defer db.Close()
	if mode == store.Create {
		full, err := filepath.Abs(path)
		if err != nil {
			full = path
		}
		fmt.Fprintf(c.err, "new database created: %s\n", full)
	}
	var cp store.Checkpoint
	err = db.Update(ctx, func(w store.Writer) error {
		origin := ""
		latest, err := w.LatestCheckpoint()
		if err == nil {
			origin = latest.Head.Origin
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := signed.Check(w, origin); err != nil {
			return err
		}
		cp, err = change(w)
		return err
	})
	if err != nil {
		return err
	}
	if len(cp.Signed) == 0 {
		fmt.Fprintln(c.err, "note: no checkpoint covers this entry yet; run 'scopex log checkpoint'")
		return nil
	}
	// The log is committed by now, so a failure here must not look like a
	// failed change. The next checkpoint command writes the record again.
	if err := signed.Record(cp.Head); err != nil {
		fmt.Fprintf(c.err, "warning: the checkpoint is saved, but the file that protects against an old copy of the database is not (%v); "+
			"run 'scopex log checkpoint' again\n", cause(err))
	}
	return nil
}

func resultIndex(index int64) map[string]any {
	return map[string]any{"index": index}
}

func eventTime(raw string) (time.Time, error) {
	now := time.Now().UTC()
	at, err := instant(raw, now)
	if err != nil {
		return time.Time{}, err
	}
	if at.After(now) {
		return time.Time{}, errors.New("log event time is in the future")
	}
	return at, nil
}
