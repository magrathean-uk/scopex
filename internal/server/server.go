// Package server implements the scopexd HTTP service.
package server

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	sessionTTL   = 8 * time.Hour
	loginTTL     = 10 * time.Minute
	challengeTTL = 5 * time.Minute
	// anonymousQuota bounds the live entries one client (IPv4 address or
	// IPv6 /64) holds in any anonymous table.
	anonymousQuota = 64
	// ceremonyQuota bounds the live ceremonies of one principal in each table.
	ceremonyQuota = 8
	auditTimeout  = 3 * time.Second
	timeFormat    = time.RFC3339Nano
)

type Resolver interface {
	LookupTXT(context.Context, string) ([]string, error)
}

type Options struct {
	Logger       *slog.Logger
	Resolver     Resolver
	GoogleAdmin  oidc.GoogleAdministrator
	EntraDomains oidc.EntraDomains
}

type Server struct {
	cfg                 Config
	log                 store.Store
	closeLog            func() error
	state               *sql.DB
	unlock              func() error
	logger              *slog.Logger
	resolver            Resolver
	signer              *logsign.Signer
	highWater           logsign.HighWater
	webPolicy           sig.WebAuthnPolicy
	providers           map[string]*oidc.Provider
	proxies             []netip.Prefix
	mux                 *http.ServeMux
	inflight            chan struct{}
	ipRate, accountRate *authz.Limiter
	signupRate          *authz.Limiter
	loginAEAD           cipher.AEAD
	usedLogins          *authz.Expiring[struct{}]
	registrations       *authz.Expiring[ceremony] // passkey registration
	ceremonies          *authz.Expiring[ceremony] // signing and revocation
	nonces              *authz.Expiring[verify.TesterNonce]

	anchoring *anchoring
	accounts  *accountState
	gate      requestGate
	clock     func() time.Time

	background     sync.WaitGroup
	stopBackground context.CancelFunc

	storage          writeHealth
	witnessAhead     atomic.Int64 // size of a witnessed tree that the log signed and lacks, or 0
	witnessDoubt     atomic.Bool  // a witness reports a conflict that it does not prove
	witnessesPending atomic.Bool  // not every witness has answered since the start
	auditFailed      atomic.Bool

	writes    sync.Mutex
	domainsMu sync.RWMutex
	domains   map[string]store.Record
}

func New(ctx context.Context, cfg Config, opts Options) (*Server, error) {
	proxies, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	rawKey, err := cfg.readSecret("log_key_file", cfg.LogKeyFile, 512)
	if err != nil {
		return nil, err
	}
	signer, err := logsign.New(cfg.LogOrigin, strings.TrimSpace(string(rawKey)))
	if err != nil {
		return nil, fmt.Errorf("log_key_file: %w", err)
	}
	providers := make(map[string]*oidc.Provider, len(cfg.Providers))
	for name, setting := range cfg.Providers {
		p, err := oidc.New(setting, cfg.AllowTestOIDC, opts.GoogleAdmin, opts.EntraDomains)
		if err != nil {
			return nil, fmt.Errorf("providers.%s: %w", name, err)
		}
		providers[name] = p
	}
	key, err := loginKey(&cfg)
	if err != nil {
		return nil, err
	}
	loginAEAD, err := newLoginAEAD(key)
	if err != nil {
		return nil, err
	}
	unlock, err := store.Lease(ctx, cfg.Database)
	if err != nil {
		return nil, startError(ctx, "could not take the writer lease of the log", err)
	}
	// Creating a log is a decision: under an existing key and origin an empty
	// one would be a second history.
	mode := store.Existing
	if cfg.InitLog {
		mode = store.Create
		_, missing := os.Lstat(cfg.Database)
		_, record := os.Lstat(logsign.HighWaterFor(cfg.Database).Path)
		if errors.Is(missing, os.ErrNotExist) && record == nil {
			unlock()
			return nil, fmt.Errorf("%w: its database is missing and the record of its last head is still there; restore the database, or choose another path for a new log",
				logsign.ErrRolledBack)
		}
	}
	log, err := store.OpenSQLite(ctx, cfg.Database, mode)
	if err != nil {
		unlock()
		return nil, startError(ctx, "could not open the log database", err)
	}
	state, err := openState(ctx, cfg.Database)
	if err != nil {
		log.Close()
		unlock()
		return nil, startError(ctx, "could not open the server tables", err)
	}
	anchors, err := newAnchoring(cfg.Anchoring, cfg.Database, log)
	if err != nil {
		state.Close()
		log.Close()
		unlock()
		return nil, err
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if opts.Resolver == nil {
		opts.Resolver = net.DefaultResolver
	}
	s := &Server{
		cfg: cfg, closeLog: log.Close, anchoring: anchors, state: state, unlock: unlock, logger: opts.Logger,
		resolver: opts.Resolver, loginAEAD: loginAEAD, signer: signer, highWater: logsign.HighWaterFor(cfg.Database), providers: providers, proxies: proxies,
		webPolicy: sig.WebAuthnPolicy{RPID: cfg.RPID, Origins: []string{cfg.PublicOrigin}, RequireUserVerification: true},
		inflight:  make(chan struct{}, 128), ipRate: authz.NewLimiter(cfg.IPPerMinute, 65536),
		accountRate:   authz.NewLimiter(cfg.AccountPerMinute, 65536),
		signupRate:    authz.NewWindowLimiter(signupsPerHour, time.Hour, 65536),
		usedLogins:    authz.NewExpiring[struct{}](65536),
		registrations: authz.NewExpiring[ceremony](8192), ceremonies: authz.NewExpiring[ceremony](8192),
		nonces:  authz.NewExpiring[verify.TesterNonce](8192),
		domains: make(map[string]store.Record), accounts: newAccountState(), clock: time.Now,
	}
	// Witnesses are asked after every write of the service.
	s.log = watchedStore{log, func(err error) {
		s.storage.note(err)
		if err == nil {
			anchors.wake()
		}
	}}
	if err := s.initialiseLog(ctx); err != nil {
		s.Close()
		return nil, startError(ctx, "could not start the transparency log", err)
	}
	if err := s.dropIdentityTokens(ctx); err != nil {
		s.Close()
		return nil, stateError(ctx, "could not delete the ID tokens stored by an earlier version", err)
	}
	if err := s.reconcilePublication(ctx); err != nil {
		s.Close()
		return nil, stateError(ctx, "could not reconcile issued grants", err)
	}
	s.routes()
	s.startBackground(log)
	return s, nil
}

// startBackground runs the work that goes on beside the requests until Close.
func (s *Server) startBackground(log store.Store) {
	ctx, cancel := context.WithCancel(context.Background())
	s.stopBackground = cancel
	s.background.Go(func() { s.auditLog(ctx, log) })
	s.background.Go(func() { s.maintain(ctx) })
	s.startAnchoring(ctx, log)
}

func (s *Server) Close() error {
	if s.stopBackground != nil {
		s.stopBackground()
		s.background.Wait()
	}
	return errors.Join(s.state.Close(), s.closeLog(), s.unlock())
}

func (s *Server) now() time.Time { return s.clock().UTC() }

func (s *Server) routes() {
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("GET /readyz", s.ready)
	s.accountRoutes()
	s.keyRoutes()
	s.grantRoutes()
	s.logRoutes()
	s.verifyRoutes()
	s.browserRoutes()
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if check, err := s.unready(r.Context()); err != nil {
		s.logFailure(r.Context(), "readiness check failed", err, "check", check)
		problem(w, r, http.StatusServiceUnavailable, "not_ready")
		return
	}
	warnings := s.storageWarnings()
	if s.witnessDoubt.Load() {
		warnings = append(warnings, witnessWarning)
	}
	if warnings != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "warnings": warnings})
		return
	}
	s.health(w, r)
}

// unready names the check that failed, if the server cannot issue and revoke.
func (s *Server) unready(ctx context.Context) (check string, err error) {
	if err := s.state.PingContext(ctx); err != nil {
		return "state_database", err
	}
	if err := s.maySign(); err != nil {
		return err.Error(), err
	}
	if err := s.writable(ctx); err != nil {
		return "database_write", err
	}
	head := func(view store.Reader) error {
		if _, err := s.signer.Fresh(view, s.now()); err != nil {
			return err
		}
		if err := s.highWater.Check(view, s.signer.Origin()); err != nil {
			return logFault{err}
		}
		return nil
	}
	err = s.viewRecorded(ctx, head)
	switch {
	case errors.Is(err, logsign.ErrHeadMismatch):
		return "log_head_mismatch", err
	case errors.Is(err, logsign.ErrClockBehind):
		return "clock", err
	case errors.Is(err, logsign.ErrRolledBack):
		return "log_rolled_back", err
	}
	return "log_head", err
}
