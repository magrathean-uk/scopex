package server

import (
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/oidc"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	registrationCookie = "__Host-scopex_registration"
	registrationTTL    = 30 * time.Minute
	registrationQuota  = 4
	registrationLookup = 10 * time.Second
	// orgRecordPrefix starts the TXT record at _scopex.<domain> with which
	// the holder of a domain lets a member register the organisation.
	orgRecordPrefix = "scopex-org="
)

// heldRegistration is a proved identity whose organisation is not in the log
// yet. It waits for the person's decision.
type heldRegistration struct {
	actor
	csrf     string
	label    string
	provider string
	domains  []string
	evidence canon.Digest
	expires  time.Time
}

// unregistered returns the domains to register for a new organisation, and none
// for one that is in the log. A verified domain of a known organisation is
// enough to sign in: the log entry cannot be changed, and the organisation can
// have more domains than the entry names.
func (s *Server) unregistered(ctx context.Context, org string, id oidc.Identity) ([]string, error) {
	if len(s.unclaimed(org, []string{id.Domain})) == 0 {
		return nil, errForbidden
	}
	err := s.log.View(ctx, func(r store.Reader) error {
		_, err := r.Organisation(org)
		return err
	})
	if err == nil || !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	// No target is under the initial domain that Entra gives every tenant,
	// and the registered domains cannot be changed later.
	if len(id.Domains) == 0 {
		return nil, errInitialDomain
	}
	domains := s.unclaimed(org, id.Domains)
	if len(domains) == 0 {
		return nil, errForbidden
	}
	return domains, nil
}

// unclaimed leaves out the domains that another organisation holds.
func (s *Server) unclaimed(org string, domains []string) []string {
	s.domainsMu.RLock()
	defer s.domainsMu.RUnlock()
	return slices.DeleteFunc(slices.Clone(domains), func(domain string) bool {
		record, claimed := s.domains[domain]
		return claimed && record.Entry.OrgID != org
	})
}

func (s *Server) holdRegistration(w http.ResponseWriter, a actor, provider string, id oidc.Identity, domains []string) {
	now := s.now()
	secret := authz.Token()
	s.accounts.registrations.PutFor(a.principal, registrationQuota, authz.Digest(secret), heldRegistration{
		actor: a, csrf: authz.Token(), label: accountLabel(id), provider: provider, domains: domains,
		evidence: canon.Sum(id.Evidence), expires: now.Add(registrationTTL).Truncate(time.Second),
	}, now, registrationTTL)
	secureCookie(w, registrationCookie, secret, int(registrationTTL.Seconds()))
}

func (s *Server) heldRegistration(r *http.Request) (heldRegistration, authz.Hash, bool) {
	cookie, err := r.Cookie(registrationCookie)
	if err != nil || !authz.ValidToken(cookie.Value) {
		return heldRegistration{}, authz.Hash{}, false
	}
	key := authz.Digest(cookie.Value)
	held, ok := s.accounts.registrations.Get(key, s.now())
	return held, key, ok
}

type dnsRecord struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (s *Server) registrationDetails(w http.ResponseWriter, r *http.Request) {
	held, _, ok := s.heldRegistration(r)
	if !ok {
		failed(w, r, errRegistrationExpired)
		return
	}
	if !s.accountAllowed(w, r, held.actor) {
		return
	}
	records := make([]dnsRecord, 0, len(held.domains))
	for _, domain := range held.domains {
		records = append(records, dnsRecord{"_scopex." + domain, orgRecordPrefix + held.org})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"org_id": held.org, "provider": held.provider, "domains": held.domains, "idp_admin": held.admin,
		"dns_records": records, "csrf_token": held.csrf, "expires_at": held.expires,
	})
}

// confirmRegistration writes the organisation to the log and signs the person
// in. Any member can sign in first, so a member without the administrator role
// also needs a DNS record at every domain.
func (s *Server) confirmRegistration(w http.ResponseWriter, r *http.Request) {
	held, key, ok := s.heldRegistration(r)
	if !ok {
		failed(w, r, errRegistrationExpired)
		return
	}
	if !s.accountAllowed(w, r, held.actor) {
		return
	}
	if !s.ownRequest(r, held.csrf) {
		problem(w, r, http.StatusForbidden, "csrf")
		return
	}
	if !held.admin {
		if err := s.checkOrgRecords(r.Context(), held); err != nil {
			failed(w, r, err)
			return
		}
	}
	if err := s.registerOrg(r.Context(), held, key); err != nil {
		failedWithDetail(w, r, err)
		return
	}
	if err := s.startSession(w, r, held.actor, held.label); err != nil {
		failed(w, r, err)
		return
	}
	secureCookie(w, registrationCookie, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) checkOrgRecords(ctx context.Context, held heldRegistration) error {
	lookup, cancel := context.WithTimeout(ctx, registrationLookup)
	defer cancel()
	for _, domain := range held.domains {
		txt, err := s.resolver.LookupTXT(lookup, "_scopex."+domain+".")
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return errRegistrationAdmin
		}
		if err != nil {
			s.logFailure(ctx, "DNS lookup at registration failed", err)
			return errDNS
		}
		if !slices.ContainsFunc(txt, func(record string) bool {
			return strings.TrimSpace(record) == orgRecordPrefix+held.org
		}) {
			return errRegistrationAdmin
		}
	}
	return nil
}

func (s *Server) registerOrg(ctx context.Context, held heldRegistration, key authz.Hash) error {
	s.writes.Lock()
	defer s.writes.Unlock()
	if _, live := s.accounts.registrations.Get(key, s.now()); !live {
		return errRegistrationExpired
	}
	err := s.log.View(ctx, func(r store.Reader) error {
		_, err := r.Organisation(held.org)
		return err
	})
	if err == nil {
		// A colleague was faster. The registration is theirs; this is a sign-in.
		s.takeRegistration(key)
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// The person agreed to exactly these domains.
	if len(s.unclaimed(held.org, held.domains)) != len(held.domains) {
		return store.ErrConflict
	}
	if err := s.dailyLimit(ctx, s.cfg.OrganisationsPerDay,
		`SELECT register_idx FROM organisations ORDER BY register_idx DESC`); err != nil {
		return err
	}
	if err := s.audit(ctx, s.state, held.actor, "org.register.requested", held.org); err != nil {
		return err
	}
	entry := tlog.Entry{Type: tlog.OrgRegister, OrgID: held.org, Domains: held.domains,
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: held.evidence}
	var leaf int64
	err = s.appendLog(ctx, func(w store.Writer) error {
		var err error
		// The log names the digest of the ID token. The token itself holds
		// personal data and cannot be checked once the provider changes its
		// keys, so it is not kept.
		leaf, err = w.RegisterOrg(entry, nil)
		return err
	}, nil)
	if err != nil {
		return err
	}
	s.takeRegistration(key)
	s.domainsMu.Lock()
	for _, domain := range entry.Domains {
		s.domains[domain] = store.Record{Index: leaf, Entry: entry}
	}
	s.domainsMu.Unlock()
	s.auditCommitted(ctx, held.actor, "org.register", held.org)
	return nil
}

func (s *Server) takeRegistration(key authz.Hash) {
	s.accounts.registrations.Take(key, s.now(), func(heldRegistration) bool { return true })
}

// accountLabel is the address under which an administrator recognises the
// member. It comes from the token that the provider signed. The mail address of
// an Entra account can be changed by its holder, so the sign-in name goes first.
func accountLabel(id oidc.Identity) string {
	parts := strings.Split(string(id.Evidence), ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		UPN      any `json:"upn"`
		Username any `json:"preferred_username"`
		Email    any `json:"email"`
		Verified any `json:"email_verified"`
	}
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	for _, claim := range []any{claims.UPN, claims.Username} {
		if name, ok := claim.(string); ok && strings.HasSuffix(strings.ToLower(name), "@"+id.Domain) && grant.ValidText(name, 320, false) {
			return name
		}
	}
	if email, ok := claims.Email.(string); ok && claims.Verified == true && grant.ValidText(email, 320, false) {
		return email
	}
	return ""
}
