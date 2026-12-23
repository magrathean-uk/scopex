// scopex-witness serves an independent C2SP checkpoint witness.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor"
	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version.String())
		return
	}
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

type logKeys []string

func (keys *logKeys) String() string { return "" }

func (keys *logKeys) Set(value string) error {
	if len(*keys) >= 1024 {
		return errors.New("too many configured log keys")
	}
	*keys = append(*keys, value)
	return nil
}

func run(ctx context.Context, args []string) error {
	keygen := len(args) > 0 && args[0] == "keygen"
	if keygen {
		args = args[1:]
	}
	flags := flag.NewFlagSet("scopex-witness", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	name := flags.String("name", "", "C2SP witness key name")
	seedPath := flags.String("seed-file", "", "private file containing the 32-byte witness seed")
	algorithm := flags.String("algorithm", "mldsa44", "witness key algorithm (mldsa44 or ed25519)")
	var (
		listen    *string
		state     *string
		initState *bool
		keys      logKeys
	)
	if !keygen {
		listen = flags.String("listen", "127.0.0.1:8188", "HTTP listen address")
		state = flags.String("state", "", "private SQLite witness state file")
		initState = flags.Bool("init-state", false, "start a new state file; use it once, with a new witness key")
		flags.Var(&keys, "log-public-key", "trusted Ed25519 signed-note log key (repeatable)")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(os.Stdout)
			if !keygen {
				fmt.Fprintln(os.Stdout, "Use scopex-witness keygen -h to generate a witness key.")
			}
			flags.Usage()
			return err
		}
		return errors.New("invalid witness flags; use -h for usage")
	}
	if *seedPath == "" || flags.NArg() != 0 {
		return errors.New("witness requires --seed-file and no positional arguments")
	}
	if keygen {
		return generate(*name, *algorithm, *seedPath)
	}

	info, err := os.Lstat(*seedPath)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return errors.New("witness seed must be a private regular file")
	}
	seed, err := statefile.Read(*seedPath, 32)
	if err != nil {
		return err
	}
	signer, err := cosign.NewSigner(*name, *algorithm, seed)
	clear(seed)
	if err != nil {
		return err
	}
	startCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	open := anchor.OpenWitness
	notes := []string{"witness verifier key " + signer.VerifierKey()}
	if *initState {
		open = anchor.InitWitness
	} else if _, err := os.Lstat(*state); errors.Is(err, os.ErrNotExist) {
		return errors.New("the witness state file is missing; restore it, or use --init-state with a new witness key")
	}
	witness, err := open(startCtx, *state, signer, keys, time.Now)
	if err != nil {
		return err
	}
	defer witness.Close()
	witness.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	return serve(ctx, *listen, witness.Handler(), notes)
}

func generate(name, algorithm, path string) error {
	var seed [32]byte
	defer clear(seed[:])
	rand.Read(seed[:])
	signer, err := cosign.NewSigner(name, algorithm, seed[:])
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("could not create a new private witness seed file")
	}
	_, writeErr := file.Write(seed[:])
	syncErr := file.Sync()
	closeErr := file.Close()
	if errors.Join(writeErr, syncErr, closeErr) != nil {
		_ = os.Remove(path)
		return errors.New("could not save witness seed")
	}
	_, err = fmt.Fprintln(os.Stdout, signer.VerifierKey())
	return err
}

func serve(ctx context.Context, listen string, handler http.Handler, notes []string) error {
	if strings.TrimSpace(listen) == "" {
		return errors.New("witness listen address is required")
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return errors.New("witness HTTP server could not listen")
	}
	defer listener.Close()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    8 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Fprintf(os.Stderr, "witness listening on %s\n", listener.Addr())
	for _, line := range notes {
		fmt.Fprintln(os.Stderr, line)
	}
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("witness HTTP server could not listen or serve")
		}
		return nil
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return errors.New("witness server shutdown exceeded its time limit")
		}
		return nil
	}
}
