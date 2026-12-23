// Package server implements the scopexd HTTP service.
package server

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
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
	signer              string
	verifier            string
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

	writes    sync.Mutex
	domainsMu sync.RWMutex
	domains   map[string]store.Record
}

func New(ctx context.Context, cfg Config, opts Options) (*Server, error) {
	proxies, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	rawKey, err := readFile(cfg.LogKeyFile, 512, true)
	if err != nil {
		return nil, err
	}
	signer := strings.TrimSpace(string(rawKey))
	verifier, err := tlog.VerifierKey(signer)
	if err != nil || !strings.HasPrefix(verifier, cfg.LogOrigin+"+") {
		return nil, errors.New("log signing key must match the configured origin")
	}
	providers := make(map[string]*oidc.Provider, len(cfg.Providers))
	for name, setting := range cfg.Providers {
		p, err := oidc.New(setting, cfg.AllowTestOIDC, opts.GoogleAdmin, opts.EntraDomains)
		if err != nil {
			return nil, err
		}
		providers[name] = p
	}
	key, err := loginKey(cfg.LoginKeyFile)
	if err != nil {
		return nil, err
	}
	loginAEAD, err := newLoginAEAD(key)
	if err != nil {
		return nil, err
	}
	unlock, err := lockDatabase(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	log, err := store.OpenSQLite(ctx, cfg.Database)
	if err != nil {
		unlock()
		return nil, err
	}
	state, err := openState(ctx, cfg.Database)
	if err != nil {
		log.Close()
		unlock()
		return nil, err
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
		cfg: cfg, log: nudgingStore{log, anchors.wake}, closeLog: log.Close, anchoring: anchors, state: state, unlock: unlock, logger: opts.Logger,
		resolver: opts.Resolver, loginAEAD: loginAEAD, signer: signer, verifier: verifier, providers: providers, proxies: proxies,
		webPolicy: sig.WebAuthnPolicy{RPID: cfg.RPID, Origins: []string{cfg.PublicOrigin}, RequireUserVerification: true},
		inflight:  make(chan struct{}, 128), ipRate: authz.NewLimiter(cfg.IPPerMinute, 65536),
		accountRate:   authz.NewLimiter(cfg.AccountPerMinute, 65536),
		signupRate:    authz.NewWindowLimiter(signupsPerHour, time.Hour, 65536),
		usedLogins:    authz.NewExpiring[struct{}](65536),
		registrations: authz.NewExpiring[ceremony](8192), ceremonies: authz.NewExpiring[ceremony](8192),
		nonces:  authz.NewExpiring[verify.TesterNonce](8192),
		domains: make(map[string]store.Record),
	}
	if err := s.initialiseLog(ctx); err != nil {
		s.Close()
		return nil, errors.New("could not initialise or authenticate the transparency log")
	}
	if err := s.reconcilePublication(ctx); err != nil {
		s.Close()
		return nil, errors.New("could not reconcile issued grants")
	}
	s.routes()
	s.startAnchoring(log)
	return s, nil
}

func (s *Server) Close() error {
	s.stopAnchoring()
	return errors.Join(s.state.Close(), s.closeLog(), s.unlock())
}

func (s *Server) now() time.Time { return time.Now().UTC() }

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
	if err := s.state.PingContext(r.Context()); err != nil {
		s.logFailure(r.Context(), "readiness check failed", err, "check", "state_database")
		problem(w, r, http.StatusServiceUnavailable, "not_ready")
		return
	}
	err := s.log.View(r.Context(), func(view store.Reader) error {
		_, err := s.checkedHead(view)
		return err
	})
	if err != nil {
		check := "log_head"
		if errors.Is(err, store.ErrConflict) {
			check = "log_head_mismatch"
		}
		s.logFailure(r.Context(), "readiness check failed", err, "check", check)
		problem(w, r, http.StatusServiceUnavailable, "not_ready")
		return
	}
	s.health(w, r)
}
