// Command scopex-mcp serves read-only Scopex verification tools.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/magrathean-uk/scopex/internal/mcpserver"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("scopex-mcp", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	root := f.String("root", ".", "directory containing readable PDF and bundle files")
	trust := f.String("log-public-key", "", "trusted signed-note public key file (required)")
	origin := f.String("origin", "scopex-local", "trusted log origin")
	server := f.String("server-url", "", "Scopex service origin for live verification")
	tokenPath := f.String("server-token-file", "", "private bearer token file for bundle retrieval by grant ID")
	testerPath := f.String("tester-key", "", "private Ed25519 tester key file for live proof of possession")
	httpAddr := f.String("http", "", "loopback HTTP listen address (default: use stdio)")
	age := f.Duration("max-checkpoint-age", verify.DefaultMaxCheckpointAge, "maximum offline checkpoint age")
	minimum := f.Int("minimum-signers", 1, "required number of distinct signers")
	strong := f.Bool("require-strong-signers", false, "require enough admin or domain-control signers")
	rp := f.String("rp-id", "", "trusted WebAuthn relying party ID")
	requireTester := f.Bool("require-tester", false, "deny unless the tester proves possession of the grant's tester key (default on when --server-url is set)")
	acceptAsserted := f.Bool("accept-asserted", false, "let check_target authorise targets the organisation only asserted (RISK: nobody proved the organisation owns them)")
	dnsCheck := f.Bool("dns-check", false, "check signing keys against _scopex TXT records in live DNS (default on when the host has a network)")
	independent := f.Bool("require-independent-identity", false, "treat an operator-attested organisation identity as a warning, so check_target denies")
	var origins []string
	f.Func("allowed-origin", "trusted WebAuthn origin, repeatable", func(value string) error {
		origins = append(origins, value)
		return nil
	})
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(os.Stderr)
			f.Usage()
			return nil
		}
		return errors.New("invalid arguments. Use --help")
	}
	explicit := make(map[string]bool)
	f.Visit(func(fl *flag.Flag) { explicit[fl.Name] = true })
	if !explicit["require-tester"] {
		*requireTester = *server != ""
	}
	if !explicit["dns-check"] {
		*dnsCheck = hasNetwork()
	}
	if f.NArg() > 0 || *age <= 0 || *minimum < 1 || *minimum > sig.MaxSignatures {
		return errors.New("invalid Scopex MCP configuration")
	}
	key, err := bootstrapFile(*trust, false)
	if err != nil {
		return errors.New("could not read trusted log key")
	}
	cfg := mcpserver.Config{
		Root: *root, ServerURL: *server,
		Policy: verify.Policy{
			LogOrigin: *origin, LogVerifierKey: string(key), WebAuthn: sig.WebAuthnPolicy{RPID: *rp, Origins: origins},
			MaxCheckpointAge: *age, MinimumSigners: *minimum, RequireStrongSigners: *strong,
			RequireTester: *requireTester, RequireIndependentIdentity: *independent,
		},
		AcceptAsserted: *acceptAsserted,
	}
	if *dnsCheck {
		cfg.Policy.KeyIdentity = verify.DNSIdentity{Resolver: net.DefaultResolver, Timeout: verify.DefaultDNSTimeout}
	}
	if *tokenPath != "" {
		token, err := bootstrapFile(*tokenPath, true)
		if err != nil {
			return errors.New("could not read private Scopex server token")
		}
		cfg.ServerToken = string(token)
	}
	if *testerPath != "" {
		raw, err := bootstrapFile(*testerPath, true)
		if err != nil {
			return errors.New("could not read private tester key")
		}
		key, err := base64.StdEncoding.Strict().DecodeString(string(raw))
		if err != nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal([]byte(base64.StdEncoding.EncodeToString(key)), raw) {
			return errors.New("invalid tester key encoding")
		}
		cfg.TesterKey = ed25519.PrivateKey(key)
	}
	service, err := mcpserver.Open(cfg)
	if err != nil {
		return err
	}
	defer service.Close()
	if *httpAddr == "" {
		return service.RunStdio(ctx)
	}
	return serveHTTP(ctx, *httpAddr, service.HTTPHandler())
}

// hasNetwork reports whether any interface other than loopback is up with a
// routable unicast address; only then is a live DNS check worth attempting.
func hasNetwork() bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil && prefix.Addr().IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}

func bootstrapFile(path string, private bool) ([]byte, error) {
	invalid := errors.New("unreadable configuration file")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > 512 {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > 512 ||
		(private && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || len(b) > 512 {
		return nil, invalid
	}
	return bytes.TrimSpace(b), nil
}

func serveHTTP(ctx context.Context, address string, handler http.Handler) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return errors.New("HTTP requires a loopback IP address and port")
	}
	listener, err := net.Listen("tcp", addr.String())
	if err != nil {
		return errors.New("could not listen on the configured HTTP address")
	}
	srv := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	stop := context.AfterFunc(ctx, func() {
		// Active requests are read-only. Closing the listener and connections
		// unblocks Serve, and request contexts cancel any live lookups.
		_ = srv.Close()
	})
	defer stop()
	fmt.Fprintf(os.Stderr, "scopex-mcp listening on %s\n", listener.Addr())
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("HTTP server stopped unexpectedly")
	}
	return nil
}
