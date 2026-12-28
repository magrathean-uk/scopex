package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
)

const (
	sessionCookie = "__Host-scopex_session"
	loginCookie   = "__Host-scopex_oidc"

	testerTokenTTL = 90 * 24 * time.Hour
)

type session struct {
	actor
	csrf    string
	created time.Time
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
	if mutate && !s.ownRequest(r, x.csrf) {
		problem(w, r, http.StatusForbidden, "csrf")
		return actor{}, false
	}
	return x.actor, true
}

// ownRequest reports whether a request comes from our own pages: it carries the
// caller's CSRF token, and the origin, if the browser names one, is ours.
func (s *Server) ownRequest(r *http.Request, token string) bool {
	origins := r.Header.Values("Origin")
	csrf := r.Header.Values("X-CSRF-Token")
	return (len(origins) == 0 || (len(origins) == 1 && origins[0] == s.cfg.PublicOrigin)) &&
		len(csrf) == 1 && authz.Equal([]byte(csrf[0]), []byte(token))
}

func bearerToken(r *http.Request) string {
	if headers := r.Header.Values("Authorization"); len(headers) == 1 {
		scheme, value, found := strings.Cut(headers[0], " ")
		if found && strings.EqualFold(scheme, "Bearer") && authz.ValidToken(value) {
			return value
		}
	}
	return ""
}

func (s *Server) authenticateTester(w http.ResponseWriter, r *http.Request) (actor, bool) {
	token := bearerToken(r)
	if token == "" {
		testerUnauthorized(w, r)
		return actor{}, false
	}
	digest := authz.Digest(token)
	var a actor
	var stored []byte
	var lastUsed string
	err := s.state.QueryRowContext(r.Context(), "SELECT tester,digest,last_used FROM server_tokens WHERE digest=? AND expires>?",
		digest[:], s.now().Unix()).Scan(&a.tester, &stored, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !authz.Equal(digest[:], stored)) {
		testerUnauthorized(w, r)
		return actor{}, false
	}
	if err != nil {
		failed(w, r, err)
		return actor{}, false
	}
	if !s.accountAllowed(w, r, a) {
		return actor{}, false
	}
	s.noteTokenUse(r.Context(), digest, lastUsed)
	return a, true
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
		s.refuseSignIn(w, r, signInFailure{provider: name, kind: "login_state", step: "parameters"})
		return
	}
	now := s.now()
	flow, opened := s.openLogin(binder.Value, now)
	if !opened || flow.Provider != name || !authz.Equal([]byte(flow.State), []byte(q.Get("state"))) {
		s.refuseSignIn(w, r, signInFailure{provider: name, kind: "login_state", step: "cookie"})
		return
	}
	// A replayed cookie is refused before the code exchange. The set is
	// charged per client and evicts its oldest entries, so it cannot block
	// sign-in; the provider's single-use code backs it up after eviction.
	used := authz.Digest("login:" + flow.State)
	if _, replay := s.usedLogins.Get(used, now); replay {
		s.refuseSignIn(w, r, signInFailure{provider: name, kind: "login_state", step: "replay"})
		return
	}
	s.usedLogins.PutFor(clientKey(s.clientIP(r)), anonymousQuota, used, struct{}{}, now, loginTTL)
	secureCookie(w, loginCookie, "", -1)
	if q.Get("error") != "" {
		s.refuseSignIn(w, r, authorizationFailure(name, q.Get("error")))
		return
	}
	id, err := p.Complete(r.Context(), s.callbackURL(name), q.Get("code"), flow.Nonce, flow.PKCE)
	if err != nil {
		s.refuseSignIn(w, r, identityFailure(name, err))
		return
	}
	org := stableID("org", name, id.Issuer, id.Tenant)
	a := actor{org: org, principal: stableID("principal", org, id.Subject), admin: id.Admin}
	if ok, wait := s.accountRate.AllowWait(a.id(), now); !ok {
		retryAfter(w, wait)
		s.signInProblem(w, r, http.StatusTooManyRequests, "rate_limited")
		return
	}
	next := "/login/complete"
	domains, err := s.unregistered(r.Context(), a.org, id)
	switch {
	case err != nil:
	case len(domains) != 0:
		// The entry is public and permanent, so a person decides on it first.
		s.holdRegistration(w, a, name, id, domains)
		next = "/login/register"
	default:
		err = s.startSession(w, r, a, accountLabel(id))
	}
	if err != nil {
		s.signInFailed(w, r, name, err)
		return
	}
	w.Header().Set("Location", next)
	w.WriteHeader(http.StatusSeeOther)
}

// startSession replaces the browser's session with a new one for the account.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, a actor, label string) error {
	var replaced *authz.Hash
	_, old, ok, err := s.currentSession(r)
	if err != nil {
		return err
	}
	if ok {
		replaced = &old
	}
	secret := authz.Token()
	if err := s.saveSession(r.Context(), authz.Digest(secret), session{actor: a, csrf: authz.Token()}, label, replaced); err != nil {
		return err
	}
	secureCookie(w, sessionCookie, secret, int(sessionTTL.Seconds()))
	return nil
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
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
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

type issuedToken struct {
	ID        string    `json:"token_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

type signupRequest struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	Nonce     []byte `json:"nonce"`
	Signature []byte `json:"signature"`
}

func (s *Server) signupNonce(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	nonce := make([]byte, len(authz.Hash{}))
	rand.Read(nonce)
	s.accounts.signupNonces.PutFor(clientKey(s.clientIP(r)), anonymousQuota, authz.Hash(nonce), struct{}{}, now, challengeTTL)
	writeJSON(w, http.StatusOK, map[string]any{
		"nonce": nonce, "expires_at": now.Add(challengeTTL), "origin": s.cfg.PublicOrigin,
	})
}

// signup creates an account for the holder of a tester key, or gives the holder
// back the one they have and ends its other tokens. The public key stands in
// every grant, so it proves nothing: the private key has to sign.
func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	var input signupRequest
	if !readJSON(w, r, &input) {
		return
	}
	// The name goes into every draft of this account, and a new grant refuses
	// invisible characters.
	if strings.TrimSpace(input.Name) == "" || !grant.ValidText(input.Name, 200, false) ||
		strings.ContainsFunc(input.Name, grant.Disguised) || !sig.ValidEd25519PublicKey(input.PublicKey) {
		failed(w, r, errInvalid)
		return
	}
	if len(input.Nonce) != len(authz.Hash{}) {
		failed(w, r, errKeyProof)
		return
	}
	// A body that cannot succeed does not use up one of the few sign-ups.
	if ok, wait := s.signupRate.AllowWait(clientKey(s.clientIP(r)), s.now()); !ok {
		rateLimited(w, r, wait)
		return
	}
	_, live := s.accounts.signupNonces.Take(authz.Hash(input.Nonce), s.now(), func(struct{}) bool { return true })
	if !live || !sig.VerifyEd25519(input.PublicKey, sig.SignUpMessage(s.cfg.PublicOrigin, input.Nonce, input.PublicKey), input.Signature) {
		failed(w, r, errKeyProof)
		return
	}
	fingerprint, err := testerFingerprint(input.PublicKey)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	var a actor
	var token issuedToken
	s.writes.Lock()
	defer s.writes.Unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		action := "tester.sign-in"
		err := tx.QueryRowContext(ctx, `UPDATE server_testers SET name=? WHERE rowid=
			(SELECT max(rowid) FROM server_testers WHERE fingerprint=?) RETURNING id`, input.Name, fingerprint[:]).Scan(&a.tester)
		if errors.Is(err, sql.ErrNoRows) {
			action, a.tester = "tester.register", opaqueID("tester")
			_, err = tx.ExecContext(ctx, "INSERT INTO server_testers(id,name,public_key,fingerprint) VALUES (?,?,?,?)",
				a.tester, input.Name, input.PublicKey, fingerprint[:])
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_tokens WHERE tester IN
			(SELECT id FROM server_testers WHERE public_key=?)`, input.PublicKey); err != nil {
			return err
		}
		token, err = s.insertTesterToken(ctx, tx, a)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, a, action, a.tester)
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
	now := s.now()
	token := issuedToken{ID: opaqueID("token"), Token: authz.Token(), ExpiresAt: now.Add(testerTokenTTL).Truncate(time.Second)}
	digest := authz.Digest(token.Token)
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_tokens WHERE expires<=?`, now.Unix()); err != nil {
		return issuedToken{}, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO server_tokens(id,tester,digest,created_at,expires)
		SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM server_tokens WHERE tester=?)<20`,
		token.ID, a.tester, digest[:], now.Format(timeFormat), token.ExpiresAt.Unix(), a.tester)
	if err != nil {
		return issuedToken{}, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return issuedToken{}, store.ErrConflict
	}
	if err := endIdleTime(ctx, tx, `SELECT ?`, a.tester); err != nil {
		return issuedToken{}, err
	}
	return token, s.audit(ctx, tx, a, "tester.token.add", token.ID)
}

func (s *Server) newTesterToken(w http.ResponseWriter, r *http.Request, a actor) {
	var token issuedToken
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(r.Context(), s.state, func(tx *sql.Tx) error {
		err := s.countTokenChange(r.Context(), tx, a.tester)
		if err == nil {
			token, err = s.insertTesterToken(r.Context(), tx, a)
		}
		return err
	})
	if err != nil {
		failedWithDetail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, token)
}

func (s *Server) revokeTesterToken(w http.ResponseWriter, r *http.Request, a actor) {
	token := r.PathValue("token_id")
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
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
	s.mux.HandleFunc("GET /v1/login/registration", s.registrationDetails)
	s.mux.HandleFunc("POST /v1/login/registration", withoutBody(s.confirmRegistration))
	s.mux.HandleFunc("GET /v1/session", s.orgRoute(false, s.sessionDetails))
	s.mux.HandleFunc("POST /v1/logout", withoutBody(s.orgRoute(true, s.logout)))
	s.mux.HandleFunc("POST /v1/session/end-all", withoutBody(s.orgRoute(true, s.endOwnSessions)))
	s.mux.HandleFunc("GET /v1/org/members", s.orgRoute(false, s.listMembers))
	s.mux.HandleFunc("POST /v1/org/members/{principal}/sessions/end", withoutBody(s.orgRoute(true, s.blockMember)))
	s.mux.HandleFunc("DELETE /v1/org/members/{principal}/block", withoutBody(s.orgRoute(true, s.unblockMember)))
	s.mux.HandleFunc("GET /v1/org/policy", s.orgRoute(false, s.policyDetails))
	s.mux.HandleFunc("PUT /v1/org/policy", s.orgRoute(true, s.setPolicy))
	s.mux.HandleFunc("GET /v1/testers/nonce", s.signupNonce)
	s.mux.HandleFunc("POST /v1/testers", s.signup)
	s.mux.HandleFunc("GET /v1/tester/tokens", s.testerRoute(s.listTesterTokens))
	s.mux.HandleFunc("POST /v1/tester/tokens", withoutBody(s.testerRoute(s.newTesterToken)))
	s.mux.HandleFunc("POST /v1/tester/tokens/revoke-others", withoutBody(s.testerRoute(s.revokeOtherTokens)))
	s.mux.HandleFunc("DELETE /v1/tester/tokens/{token_id}", withoutBody(s.testerRoute(s.revokeTesterToken)))
	s.mux.HandleFunc("POST /v1/tester/invitations", s.testerRoute(s.redeemInvitation))
	s.mux.HandleFunc("GET /v1/org/testers/invitations", s.orgRoute(false, s.listInvitations))
	s.mux.HandleFunc("DELETE /v1/org/testers/invitations/{id}", withoutBody(s.orgRoute(true, s.cancelInvitation)))
	s.mux.HandleFunc("POST /v1/org/testers/invitations", withoutBody(s.orgRoute(true, s.createInvitation)))
	s.mux.HandleFunc("GET /v1/org/testers", s.orgRoute(false, s.listAllowedTesters))
	s.mux.HandleFunc("POST /v1/org/testers", s.orgRoute(true, s.allowTester))
	s.mux.HandleFunc("DELETE /v1/org/testers/{fingerprint}", withoutBody(s.orgRoute(true, s.disallowTester)))
}

// accountSchema holds testers, their tokens, the members and the policy of each
// organisation. migrateAccounts adds the later columns.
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
) STRICT;` + policySchema + memberSchema
