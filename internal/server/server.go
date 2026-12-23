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
	s.mux.HandleFunc("GET /v1/providers", s.listProviders)
	s.mux.HandleFunc("GET /v1/login/{provider}", s.startLogin)
	s.mux.HandleFunc("GET /v1/login/{provider}/callback", s.finishLogin)
	s.mux.HandleFunc("GET /v1/session", s.orgRoute(false, s.sessionDetails))
	s.mux.HandleFunc("POST /v1/logout", withoutBody(s.orgRoute(true, s.logout)))
	s.mux.HandleFunc("PUT /v1/org/policy", s.orgRoute(true, s.setPolicy))
	s.mux.HandleFunc("GET /v1/org/keys", s.orgRoute(false, s.listKeys))
	s.mux.HandleFunc("POST /v1/org/keys/ed25519", s.orgRoute(true, s.addRawKey))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn/options", s.orgRoute(true, s.registrationOptions))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn", s.orgRoute(true, s.registerKey))
	s.mux.HandleFunc("POST /v1/org/keys/{key}/revoke", withoutBody(s.orgRoute(true, s.revokeKey)))

	s.mux.HandleFunc("POST /v1/testers", s.signup)
	s.mux.HandleFunc("POST /v1/tester/tokens", withoutBody(s.testerRoute(s.newTesterToken)))
	s.mux.HandleFunc("DELETE /v1/tester/tokens/{token_id}", withoutBody(s.testerRoute(s.revokeTesterToken)))
	s.mux.HandleFunc("POST /v1/tester/drafts", s.testerRoute(s.createDraft))
	s.mux.HandleFunc("POST /v1/tester/invitations", s.testerRoute(s.redeemInvitation))
	s.mux.HandleFunc("POST /v1/org/testers/invitations", withoutBody(s.orgRoute(true, s.createInvitation)))
	s.mux.HandleFunc("POST /v1/org/testers", s.orgRoute(true, s.allowTester))
	s.mux.HandleFunc("DELETE /v1/org/testers/{fingerprint}", withoutBody(s.orgRoute(true, s.disallowTester)))
	s.mux.HandleFunc("POST /v1/org/drafts", s.orgRoute(true, s.createDraft))
	s.mux.HandleFunc("GET /v1/org/drafts", s.orgRoute(false, s.pendingDrafts))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}", withoutBody(s.orgRoute(true, s.discardDraft)))
	s.mux.HandleFunc("DELETE /v1/org/drafts/{grant}/approval", withoutBody(s.orgRoute(true, s.withdrawApproval)))
	s.mux.HandleFunc("GET /v1/org/grants", s.orgRoute(false, s.issuedGrants))
	s.mux.HandleFunc("GET /v1/grants/{grant}", s.ownerRoute(false, s.readGrant))
	s.mux.HandleFunc("GET /v1/grants/{grant}/bundle", s.ownerRoute(false, s.readBundle))
	s.mux.HandleFunc("POST /v1/grants/{grant}/presenters", withoutBody(s.ownerRoute(true, s.createPresenter)))
	s.mux.HandleFunc("DELETE /v1/grants/{grant}/presenters/{token_id}", withoutBody(s.ownerRoute(true, s.revokePresenter)))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign/options", s.orgRoute(true, s.signOptions))
	s.mux.HandleFunc("POST /v1/org/drafts/{grant}/sign", s.orgRoute(true, s.signDraft))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke/options", s.orgRoute(true, s.revocationOptions))
	s.mux.HandleFunc("POST /v1/org/grants/{grant}/revoke", s.orgRoute(true, s.revokeGrant))

	s.mux.HandleFunc("GET /v1/log/checkpoints/latest", s.latestCheckpoint)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}", s.checkpointBySize)
	s.mux.HandleFunc("GET /v1/log/checkpoints/{size}/anchoring", s.checkpointAnchoring)
	s.mux.HandleFunc("GET /v1/log/entries/{index}", s.logEntry)
	s.mux.HandleFunc("GET /v1/log/proofs/inclusion", s.inclusionProof)
	s.mux.HandleFunc("GET /v1/log/proofs/consistency", s.consistencyProof)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/entries", s.orgFeed)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/grants/{digest}/revocation", s.grantRevocation)
	s.mux.HandleFunc("GET /v1/log/orgs/{org}/keys/{key}/revocation", s.keyRevocation)
	s.mux.HandleFunc("POST /v1/revocation-status", s.revocationStatus)
	s.mux.HandleFunc("GET /v1/orgs/{domain}", s.orgByDomain)
	s.mux.HandleFunc("GET /v1/verify/nonce", s.testerNonce)
	s.mux.HandleFunc("POST /v1/verify", s.verifyGrant)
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
