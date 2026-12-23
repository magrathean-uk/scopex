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
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"syscall"
	"time"

	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/mcpserver"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
	"github.com/magrathean-uk/scopex/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version.String())
		return
	}
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	cfg, err := configure(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	service, err := mcpserver.Open(cfg.Config)
	if err != nil {
		return err
	}
	defer service.Close()
	// Standard output belongs to the MCP protocol.
	for _, line := range cfg.notices() {
		fmt.Fprintln(os.Stderr, "scopex-mcp: "+line)
	}
	if !cfg.http.IsValid() {
		return service.RunStdio(ctx)
	}
	return serveHTTP(ctx, cfg.http, mcpserver.RequireToken(cfg.httpToken, service.HTTPHandler()))
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// config is what the command line asks for. A zero http address selects stdio.
type config struct {
	mcpserver.Config
	http      netip.AddrPort
	httpToken string
}

// notices tells the operator what follows from the settings.
func (c config) notices() []string {
	notices := []string{"DNS key check (--dns-check) is " + onOff(c.Policy.KeyIdentity != nil)}
	if c.Policy.RequireTester && len(c.TesterKey) == 0 {
		notices = append(notices, "--require-tester is on and --tester-key is not set, so no target can be authorised")
	}
	switch {
	case c.ServerURL != "":
	case c.AcceptUncheckedRevocation:
		notices = append(notices, "--accept-unchecked-revocation is on and --server-url is not set, so a grant that was revoked can still be authorised")
	default:
		notices = append(notices, "--server-url is not set, so revocation cannot be checked and no target can be authorised")
	}
	return notices
}

// configure reads the flags and the files that they name. Its errors name the
// flag and the reason, never the value.
func configure(args []string) (config, error) {
	f := flag.NewFlagSet("scopex-mcp", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	root := f.String("root", ".", "directory containing readable PDF and bundle files")
	trust := f.String("log-public-key", "", "trusted signed-note public key file (required)")
	origin := f.String("origin", "scopex-local", "trusted log origin")
	server := f.String("server-url", "", "public origin of the Scopex service, exactly as its operator configured it, for live revocation and tester checks (without it check_target authorises nothing)")
	tokenPath := f.String("server-token-file", "", "private bearer token file for bundle retrieval by grant ID")
	testerPath := f.String("tester-key", "", "private Ed25519 tester key file for live proof of possession")
	httpAddr := f.String("http", "", "loopback HTTP listen address, needs --http-token-file (default: use stdio)")
	httpTokenPath := f.String("http-token-file", "", "private file with the bearer token that HTTP clients must send")
	age := f.Duration("max-checkpoint-age", verify.DefaultMaxCheckpointAge, "maximum offline checkpoint age")
	minimum := f.Int("minimum-signers", 1, "required number of distinct signer keys; it counts keys, not people")
	strong := f.Bool("require-strong-signers", false, "require enough admin or domain-control signers")
	rp := f.String("rp-id", "", "trusted WebAuthn relying party ID")
	requireTester := f.Bool("require-tester", false, "deny unless the tester proves possession of the grant's tester key (default on when --server-url is set)")
	acceptUnchecked := f.Bool("accept-unchecked-revocation", false, "let check_target authorise targets without --server-url, when nobody can say whether the grant was revoked (RISK: a revoked grant still passes)")
	userVerification := f.Bool("require-user-verification", true, "refuse a passkey signature that was made without a PIN or biometric check")
	quorum := f.Int("witness-quorum", 0, "number of --witness-key witnesses that must have cosigned the checkpoint of the bundle (default: all of them)")
	dnsCheck := f.Bool("dns-check", true, "check signing keys against _scopex TXT records in live DNS")
	independent := f.Bool("require-independent-identity", false, "treat an operator-attested organisation identity as a warning, so check_target denies")
	var origins []string
	f.Func("allowed-origin", "trusted WebAuthn origin, repeatable", func(value string) error {
		origins = append(origins, value)
		return nil
	})
	var witnesses []string
	f.Func("witness-key", "trusted C2SP witness verifier key as text, repeatable (default: none, so witnesses are not checked)", func(value string) error {
		witnesses = append(witnesses, value)
		return nil
	})
	var claims []mcpserver.AcceptedClaim
	f.Func("accept-asserted", "`ORG_ID` or ORG_ID=SELECTOR, repeatable: let check_target authorise targets that this organisation only asserted (RISK: nobody proved that it owns them, so check that first)", func(value string) error {
		claim, err := mcpserver.ParseAcceptedClaim(value)
		claims = append(claims, claim)
		return err
	})
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(os.Stderr)
			f.Usage()
			return config{}, flag.ErrHelp
		}
		return config{}, flagError(f, err)
	}
	explicit := make(map[string]bool)
	f.Visit(func(fl *flag.Flag) { explicit[fl.Name] = true })
	if !explicit["require-tester"] {
		*requireTester = *server != ""
	}
	if f.NArg() > 0 {
		return config{}, errors.New("unexpected argument after the flags. Write a switch as --name=false. Use --help")
	}
	if *age <= 0 {
		return config{}, errors.New("--max-checkpoint-age: must be more than zero")
	}
	if *minimum < 1 || *minimum > sig.MaxSignatures {
		return config{}, fmt.Errorf("--minimum-signers: must be from 1 to %d", sig.MaxSignatures)
	}
	if explicit["witness-quorum"] && (*quorum < 1 || *quorum > len(witnesses)) {
		return config{}, errors.New("--witness-quorum: must be from 1 to the number of --witness-key flags")
	}
	key, err := bootstrapFile(*trust, false)
	if err != nil {
		return config{}, fmt.Errorf("--log-public-key: %w", err)
	}
	cfg := config{Config: mcpserver.Config{
		Root: *root, ServerURL: *server,
		Policy: verify.Policy{
			LogOrigin: *origin, LogVerifierKey: string(key),
			WebAuthn:         sig.WebAuthnPolicy{RPID: *rp, Origins: origins, RequireUserVerification: *userVerification},
			MaxCheckpointAge: *age, MinimumSigners: *minimum, RequireStrongSigners: *strong,
			RequireTester: *requireTester, RequireIndependentIdentity: *independent,
		},
		AcceptAsserted: claims, AcceptUncheckedRevocation: *acceptUnchecked,
	}}
	if len(witnesses) != 0 {
		policy := cosign.Policy{Keys: witnesses, Require: *quorum}
		if _, err := policy.ParseKeys(); err != nil {
			return config{}, errors.New("--witness-key: not a C2SP witness verifier key (NAME+ID+KEY), given twice, or too many")
		}
		cfg.Policy.Witnesses = policy
	}
	if *dnsCheck {
		cfg.Policy.KeyIdentity = verify.DNSIdentity{Resolver: net.DefaultResolver, Timeout: verify.DefaultDNSTimeout}
	}
	if *tokenPath != "" {
		token, err := bootstrapFile(*tokenPath, true)
		if err != nil {
			return config{}, fmt.Errorf("--server-token-file: %w", err)
		}
		cfg.ServerToken = string(token)
	}
	if *testerPath != "" {
		raw, err := bootstrapFile(*testerPath, true)
		if err != nil {
			return config{}, fmt.Errorf("--tester-key: %w", err)
		}
		key, err := base64.StdEncoding.Strict().DecodeString(string(raw))
		if err != nil || len(key) != ed25519.PrivateKeySize || !bytes.Equal([]byte(base64.StdEncoding.EncodeToString(key)), raw) {
			return config{}, errors.New("--tester-key: not an Ed25519 private key in base64")
		}
		cfg.TesterKey = ed25519.PrivateKey(key)
	}
	if *httpAddr != "" {
		addr, err := netip.ParseAddrPort(*httpAddr)
		if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			return config{}, errors.New("--http: must be a loopback IP address and port")
		}
		token, err := bootstrapFile(*httpTokenPath, true)
		if err != nil {
			return config{}, fmt.Errorf("--http-token-file, required with --http: %w", err)
		}
		if len(token) < 32 || bytes.ContainsFunc(token, func(r rune) bool { return r < '!' || r > '~' }) {
			return config{}, errors.New("--http-token-file: must hold at least 32 printable ASCII characters without spaces")
		}
		cfg.http, cfg.httpToken = addr, string(token)
	}
	return cfg, nil
}

var (
	unknownFlag  = regexp.MustCompile(`^flag provided but not defined: -([a-z][a-z-]{0,39})$`)
	needsValue   = regexp.MustCompile(`^flag needs an argument: -(.+)$`)
	invalidValue = regexp.MustCompile(`^invalid (?:boolean )?value .* for (?:flag )?-(\S+?): `)
)

// flagHints replaces the short text for a flag whose value needs explaining.
var flagHints = map[string]string{
	"accept-asserted": "name the organisation whose claim you checked, as ORG_ID or ORG_ID=SELECTOR, for example example-org=192.0.2.0/24",
}

// flagError names the flag in a flag package error and drops the value.
func flagError(f *flag.FlagSet, err error) error {
	hint := func(name, text string) error {
		if special, ok := flagHints[name]; ok {
			text = special
		}
		return fmt.Errorf("--%s: %s. Use --help", name, text)
	}
	text := err.Error()
	if m := unknownFlag.FindStringSubmatch(text); m != nil {
		return fmt.Errorf("--%s: unknown flag. Use --help", m[1])
	}
	if m := needsValue.FindStringSubmatch(text); m != nil && f.Lookup(m[1]) != nil {
		return hint(m[1], "needs a value")
	}
	if m := invalidValue.FindStringSubmatch(text); m != nil && f.Lookup(m[1]) != nil {
		return hint(m[1], "invalid value")
	}
	return errors.New("invalid flag syntax. Use --help")
}

// bootstrapFile reads a small file named by a flag. Its errors give the reason
// only, and the caller adds the flag.
func bootstrapFile(path string, private bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("not set")
	}
	before, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, errors.New("the file does not exist")
	case err != nil:
		return nil, errors.New("the file cannot be read")
	case before.Mode()&os.ModeSymlink != 0:
		return nil, errors.New("the file is a symbolic link")
	case !before.Mode().IsRegular():
		return nil, errors.New("not a regular file")
	case before.Size() > 512:
		return nil, errors.New("the file is larger than 512 bytes")
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrPermission) {
		return nil, errors.New("no permission to read the file")
	}
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, errors.New("the file changed while it was read")
	}
	if private && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("the file permissions let other users in, use mode 0600")
	}
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	if len(b) > 512 {
		return nil, errors.New("the file is larger than 512 bytes")
	}
	return bytes.TrimSpace(b), nil
}

func serveHTTP(ctx context.Context, addr netip.AddrPort, handler http.Handler) error {
	listener, err := net.Listen("tcp", addr.String())
	if err != nil {
		return errors.New("--http: could not listen on this address")
	}
	const readTimeout = 10 * time.Second
	srv := &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: readTimeout,
		// The time to write starts before the body is read, so it has to cover the
		// request, the whole tool call and the answer.
		WriteTimeout: readTimeout + mcpserver.CallTimeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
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
