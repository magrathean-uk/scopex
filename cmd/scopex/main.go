// Command scopex issues and verifies grants using a local SQLite transparency log.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
)

const localOrigin = "scopex-local"
const localDatabase = "scopex.sqlite"

const usage = `usage: scopex [--json] <command>
  keygen signer|tester|log
  org add
  key add|revoke
  grant new|sign|issue|revoke
  bundle verify
  log checkpoint|prove|verify-consistency
  pdf build|extract|verify
  monitor follow
  anchor witness|timestamp|verify

Run 'scopex <command> -h' for the flags and output of one command, for example
'scopex log prove -h'. --json may appear anywhere on the command line.
`

type command struct {
	json bool
	out  io.Writer
	err  io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := command{out: os.Stdout, err: os.Stderr}
	os.Exit(c.run(ctx, os.Args[1:]))
}

type handler func(context.Context, []string) (int, error)

// extraCommands lets other files in this package add "noun verb" subcommands
// from an init function without editing the table in run.
var extraCommands = map[string]func(*command) handler{}

func (c *command) run(ctx context.Context, args []string) int {
	parsed := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--json" {
			c.json = true
		} else {
			parsed = append(parsed, arg)
		}
	}
	if len(parsed) >= 2 {
		commands := map[string]handler{
			"keygen signer": c.keygen("signer"), "keygen tester": c.keygen("tester"),
			"keygen log": c.keygen("log"), "org add": c.orgAdd,
			"key add": c.keyAdd, "key revoke": c.keyRevoke,
			"grant new": c.grantNew, "grant sign": c.grantSign,
			"grant issue": c.grantIssue, "grant revoke": c.grantRevoke,
			"bundle verify": c.bundleVerify, "log checkpoint": c.logCheckpoint,
			"log prove": c.logProve, "log verify-consistency": c.logVerifyConsistency,
		}
		for name, build := range extraCommands {
			commands[name] = build(c)
		}
		if run := commands[parsed[0]+" "+parsed[1]]; run != nil {
			code, err := run(ctx, parsed[2:])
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

// writeFile publishes a complete file atomically, preserving an existing file.
func writeFile(path string, data []byte, mode os.FileMode) error {
	if !available(path) {
		return errors.New("output path is missing or already exists")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".scopex-*")
	if err != nil {
		return errors.New("could not create output file")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return errors.New("could not set output permissions")
	}
	if _, err := f.Write(data); err != nil {
		return errors.New("could not write output file")
	}
	if err := f.Sync(); err != nil {
		return errors.New("could not sync output file")
	}
	if err := f.Close(); err != nil {
		return errors.New("could not close output file")
	}
	if err := os.Link(f.Name(), path); err != nil {
		return errors.New("could not publish output file")
	}
	return nil
}

func openExisting(ctx context.Context, path string) (*store.SQLite, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, errors.New("database file does not exist")
	}
	return store.OpenSQLite(ctx, path)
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
