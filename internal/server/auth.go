package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	sessionCookie = "__Host-scopex_session"
	loginCookie   = "__Host-scopex_oidc"
)

type session struct {
	actor
	csrf string
}

type actorHandler func(http.ResponseWriter, *http.Request, actor)

func (s *Server) orgRoute(mutate bool, f actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a, ok := s.authenticateOrg(w, r, mutate); ok {
			f(w, r, a)
		}
	}
}

func (s *Server) testerRoute(f actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a, ok := s.authenticateTester(w, r); ok {
			f(w, r, a)
		}
	}
}

func (s *Server) ownerRoute(mutate bool, f actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) != 0 {
			s.testerRoute(f)(w, r)
			return
		}
		s.orgRoute(mutate, f)(w, r)
	}
}

// currentSession reports false without an error when there is no live session,
// and an error when the state database could not answer.
func (s *Server) currentSession(r *http.Request) (session, authz.Hash, bool, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || !authz.ValidToken(cookie.Value) {
		return session{}, authz.Hash{}, false, nil
	}
	key := authz.Digest(cookie.Value)
	x, ok, err := s.loadSession(r.Context(), key)
	return x, key, ok, err
}

func (s *Server) authenticateOrg(w http.ResponseWriter, r *http.Request, mutate bool) (actor, bool) {
	x, _, ok, err := s.currentSession(r)
	if err != nil {
		failed(w, r, err)
		return actor{}, false
	}
	if !ok {
		problem(w, r, http.StatusUnauthorized, "session_required")
		return actor{}, false
	}
	if !s.accountAllowed(w, r, x.actor) {
		return actor{}, false
	}
	if mutate {
		origins := r.Header.Values("Origin")
		csrf := r.Header.Values("X-CSRF-Token")
		if (len(origins) != 0 && (len(origins) != 1 || origins[0] != s.cfg.PublicOrigin)) ||
			len(csrf) != 1 || !authz.Equal([]byte(csrf[0]), []byte(x.csrf)) {
			problem(w, r, http.StatusForbidden, "csrf")
			return actor{}, false
		}
	}
	return x.actor, true
}

func (s *Server) authenticateTester(w http.ResponseWriter, r *http.Request) (actor, bool) {
	headers := r.Header.Values("Authorization")
	var token string
	if len(headers) == 1 {
		scheme, value, found := strings.Cut(headers[0], " ")
		if found && strings.EqualFold(scheme, "Bearer") && authz.ValidToken(value) {
			token = value
		}
	}
	if token == "" {
		testerUnauthorized(w, r)
		return actor{}, false
	}
	digest := authz.Digest(token)
	var a actor
	var stored []byte
	err := s.state.QueryRowContext(r.Context(), "SELECT tester,digest FROM server_tokens WHERE digest=?", digest[:]).
		Scan(&a.tester, &stored)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !authz.Equal(digest[:], stored)) {
		testerUnauthorized(w, r)
		return actor{}, false
	}
	if err != nil {
		failed(w, r, err)
		return actor{}, false
	}
	return a, s.accountAllowed(w, r, a)
}

func testerUnauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	problem(w, r, http.StatusUnauthorized, "tester_token_required")
}

func secureCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) listProviders(w http.ResponseWriter, _ *http.Request) {
	names := make([]string, 0, len(s.providers))
	for name := range s.providers {
		names = append(names, name)
	}
	slices.Sort(names)
	writeJSON(w, http.StatusOK, names)
}

func (s *Server) callbackURL(provider string) string {
	return s.cfg.PublicOrigin + "/v1/login/" + provider + "/callback"
}

func (s *Server) startLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	p, ok := s.providers[name]
	if !ok {
		failed(w, r, store.ErrNotFound)
		return
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" {
		failed(w, r, errInvalid)
		return
	}
	flow := loginState{V: 1, Provider: name, State: authz.Token(), Nonce: authz.Token(), PKCE: authz.Token(),
		Expires: s.now().Add(loginTTL).Unix()}
	binder, err := s.sealLogin(flow)
	if err != nil {
		failed(w, r, err)
		return
	}
	secureCookie(w, loginCookie, binder, int(loginTTL.Seconds()))
	w.Header().Set("Location", p.AuthorizationURL(s.callbackURL(name), flow.State, flow.Nonce, flow.PKCE))
	w.WriteHeader(http.StatusFound)
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	p, exists := s.providers[name]
	if !exists {
		failed(w, r, store.ErrNotFound)
		return
	}
	// RFC 6749 section 4.1.2: a client ignores response parameters it does not know.
	q, err := url.ParseQuery(r.URL.RawQuery)
	binder, cookieErr := r.Cookie(loginCookie)
	if r.Method != http.MethodGet || err != nil || cookieErr != nil ||
		len(q["state"]) != 1 || len(q["code"]) > 1 || len(q["error"]) > 1 || !authz.ValidToken(q.Get("state")) {
		problem(w, r, http.StatusUnauthorized, "login_failed")
		return
	}
	now := s.now()
	flow, opened := s.openLogin(binder.Value, now)
	if !opened || flow.Provider != name || !authz.Equal([]byte(flow.State), []byte(q.Get("state"))) {
		problem(w, r, http.StatusUnauthorized, "login_failed")
		return
	}
	// A replayed cookie is refused before the code exchange. The set is
	// charged per client and evicts its oldest entries, so it cannot block
	// sign-in; the provider's single-use code backs it up after eviction.
	used := authz.Digest("login:" + flow.State)
	if _, replay := s.usedLogins.Get(used, now); replay {
		problem(w, r, http.StatusUnauthorized, "login_failed")
		return
	}
	s.usedLogins.PutFor(clientKey(s.clientIP(r)), anonymousQuota, used, struct{}{}, now, loginTTL)
	secureCookie(w, loginCookie, "", -1)
	if q.Get("error") != "" {
		problem(w, r, http.StatusUnauthorized, "login_failed")
		return
	}
	id, err := p.Complete(r.Context(), s.callbackURL(name), q.Get("code"), flow.Nonce, flow.PKCE)
	if err != nil {
		problem(w, r, http.StatusUnauthorized, "login_failed")
		return
	}
	org := stableID("org", name, id.Issuer, id.Tenant)
	a := actor{org: org, principal: stableID("principal", org, id.Subject), admin: id.Admin}
	if !s.accountAllowed(w, r, a) {
		return
	}
	if err := s.onboard(r.Context(), a, id); err != nil {
		failed(w, r, err)
		return
	}
	sessionSecret := authz.Token()
	x := session{actor: a, csrf: authz.Token()}
	var replaced *authz.Hash
	_, old, ok, err := s.currentSession(r)
	if err != nil {
		failed(w, r, err)
		return
	}
	if ok {
		replaced = &old
	}
	if err := s.saveSession(r.Context(), authz.Digest(sessionSecret), x, replaced); err != nil {
		failed(w, r, err)
		return
	}
	secureCookie(w, sessionCookie, sessionSecret, int(sessionTTL.Seconds()))
	w.Header().Set("Location", "/login/complete")
	w.WriteHeader(http.StatusSeeOther)
}

func (s *Server) onboard(ctx context.Context, a actor, id oidc.Identity) error {
	s.writes.Lock()
	defer s.writes.Unlock()
	s.domainsMu.RLock()
	record, claimed := s.domains[id.Domain]
	s.domainsMu.RUnlock()
	if claimed && record.Entry.OrgID != a.org {
		return errForbidden
	}
	var existing store.Organisation
	err := s.log.View(ctx, func(r store.Reader) error {
		var err error
		existing, err = r.Organisation(a.org)
		return err
	})
	switch {
	case err == nil:
		if !slices.Contains(existing.Entry.Domains, id.Domain) {
			return errForbidden
		}
	case errors.Is(err, store.ErrNotFound):
		// The registered domain cannot be changed later, and no target is
		// under the initial domain that Entra gives every tenant.
		if strings.HasSuffix(id.Domain, ".onmicrosoft.com") {
			return errInitialDomain
		}
		if err := s.audit(ctx, s.state, a, "org.register.requested", a.org); err != nil {
			return err
		}
		entry := tlog.Entry{Type: tlog.OrgRegister, OrgID: a.org, Domains: []string{id.Domain},
			Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(id.Evidence)}
		var leaf int64
		err = s.log.Update(ctx, func(w store.Writer) error {
			leaf, err = w.RegisterOrg(entry, id.Evidence)
			if err != nil {
				return err
			}
			_, err = s.publish(w)
			return err
		})
		if err != nil {
			return err
		}
		s.domainsMu.Lock()
		s.domains[id.Domain] = store.Record{Index: leaf, Entry: entry}
		s.domainsMu.Unlock()
		s.auditCommitted(ctx, a, "org.register", a.org)
	default:
		return err
	}
	return s.audit(ctx, s.state, a, "session.login", a.org)
}

func (s *Server) auditCommitted(ctx context.Context, a actor, action, resource string) {
	// A requested row already exists before the core write. Bound the attempt
	// to append its outcome even when the originating client disconnects.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.audit(auditCtx, s.state, a, action, resource); err != nil {
		s.logger.Error("audit outcome write failed", "request_id", requestID(ctx), "action", action)
	}
}

func (s *Server) sessionDetails(w http.ResponseWriter, r *http.Request, a actor) {
	x, _, ok, err := s.currentSession(r)
	if err != nil {
		failed(w, r, err)
		return
	}
	if !ok {
		problem(w, r, http.StatusUnauthorized, "session_required")
		return
	}
	required, err := s.minimumSigners(r.Context(), a.org)
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"org_id": a.org, "csrf_token": x.csrf, "idp_admin": a.admin, "minimum_signers": required,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, a actor) {
	_, id, _, err := s.currentSession(r)
	if err != nil {
		failed(w, r, err)
		return
	}
	if err := s.deleteSession(r.Context(), id); err != nil {
		failed(w, r, err)
		return
	}
	secureCookie(w, sessionCookie, "", -1)
	if err := s.audit(r.Context(), s.state, a, "session.logout", a.org); err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) minimumSigners(ctx context.Context, org string) (int, error) {
	var required int
	err := s.state.QueryRowContext(ctx, "SELECT signers FROM server_policies WHERE org=?", org).Scan(&required)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	return required, err
}

func (s *Server) setPolicy(w http.ResponseWriter, r *http.Request, a actor) {
	if !a.admin {
		failed(w, r, errForbidden)
		return
	}
	var input struct {
		Signers int `json:"minimum_signers"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.Signers != 1 && input.Signers != 2 {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	s.writes.Lock()
	defer s.writes.Unlock()
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_policies(org,signers) VALUES (?,?)
			ON CONFLICT(org) DO UPDATE SET signers=excluded.signers`, a.org, input.Signers); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE server_drafts SET signers=2
			WHERE org=? AND published=0 AND signers=1 AND ?=2`, a.org, input.Signers); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "org.policy", strconv.Itoa(input.Signers))
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type issuedToken struct {
	ID    string `json:"token_id"`
	Token string `json:"token"`
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	if !s.signupRate.Allow(clientKey(s.clientIP(r)), s.now()) {
		rateLimited(w, r)
		return
	}
	var input grant.Tester
	if !readJSON(w, r, &input) {
		return
	}
	if strings.TrimSpace(input.Name) == "" || !grant.ValidText(input.Name, 200, false) ||
		!sig.ValidEd25519PublicKey(input.PublicKey) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	a := actor{tester: opaqueID("tester")}
	var token issuedToken
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO server_testers(id,name,public_key) VALUES (?,?,?)",
			a.tester, input.Name, input.PublicKey); err != nil {
			return err
		}
		var err error
		token, err = s.insertTesterToken(ctx, tx, a)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "tester.register", a.tester)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		TesterID string `json:"tester_id"`
		issuedToken
	}{a.tester, token})
}

func (s *Server) insertTesterToken(ctx context.Context, tx *sql.Tx, a actor) (issuedToken, error) {
	token := issuedToken{ID: opaqueID("token"), Token: authz.Token()}
	digest := authz.Digest(token.Token)
	res, err := tx.ExecContext(ctx, `INSERT INTO server_tokens(id,tester,digest,created_at)
		SELECT ?,?,?,? WHERE (SELECT count(*) FROM server_tokens WHERE tester=?)<20`,
		token.ID, a.tester, digest[:], s.now().Format(timeFormat), a.tester)
	if err != nil {
		return issuedToken{}, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return issuedToken{}, store.ErrConflict
	}
	return token, s.audit(ctx, tx, a, "tester.token.add", token.ID)
}

func (s *Server) newTesterToken(w http.ResponseWriter, r *http.Request, a actor) {
	var token issuedToken
	err := transact(r.Context(), s.state, func(tx *sql.Tx) error {
		var err error
		token, err = s.insertTesterToken(r.Context(), tx, a)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, token)
}

func (s *Server) revokeTesterToken(w http.ResponseWriter, r *http.Request, a actor) {
	token := r.PathValue("token_id")
	ctx := r.Context()
	err := transact(ctx, s.state, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM server_tokens WHERE tester=? AND id=?", a.tester, token)
		if err := affected(result, err); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "tester.token.revoke", token)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func affected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}

func (s *Server) accountRoutes() {
	s.mux.HandleFunc("GET /v1/providers", s.listProviders)
	s.mux.HandleFunc("GET /v1/login/{provider}", s.startLogin)
	s.mux.HandleFunc("GET /v1/login/{provider}/callback", s.finishLogin)
	s.mux.HandleFunc("GET /v1/session", s.orgRoute(false, s.sessionDetails))
	s.mux.HandleFunc("POST /v1/logout", withoutBody(s.orgRoute(true, s.logout)))
	s.mux.HandleFunc("PUT /v1/org/policy", s.orgRoute(true, s.setPolicy))
	s.mux.HandleFunc("POST /v1/testers", s.signup)
	s.mux.HandleFunc("POST /v1/tester/tokens", withoutBody(s.testerRoute(s.newTesterToken)))
	s.mux.HandleFunc("DELETE /v1/tester/tokens/{token_id}", withoutBody(s.testerRoute(s.revokeTesterToken)))
	s.mux.HandleFunc("POST /v1/tester/invitations", s.testerRoute(s.redeemInvitation))
	s.mux.HandleFunc("POST /v1/org/testers/invitations", withoutBody(s.orgRoute(true, s.createInvitation)))
	s.mux.HandleFunc("POST /v1/org/testers", s.orgRoute(true, s.allowTester))
	s.mux.HandleFunc("DELETE /v1/org/testers/{fingerprint}", withoutBody(s.orgRoute(true, s.disallowTester)))
}

// accountSchema holds testers, their tokens and the policy of each organisation.
const accountSchema = `
CREATE TABLE IF NOT EXISTS server_testers (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	public_key BLOB NOT NULL CHECK(length(public_key) = 32)
) STRICT;
CREATE INDEX IF NOT EXISTS server_testers_by_key ON server_testers(public_key);
CREATE TABLE IF NOT EXISTS server_tokens (
	id TEXT PRIMARY KEY,
	tester TEXT NOT NULL REFERENCES server_testers(id),
	digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
	created_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS server_tokens_by_tester ON server_tokens(tester);
CREATE TABLE IF NOT EXISTS server_policies (
	org TEXT PRIMARY KEY,
	signers INTEGER NOT NULL CHECK(signers IN (1, 2))
) STRICT;`
