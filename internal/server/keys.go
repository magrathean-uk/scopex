package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
	"github.com/magrathean-uk/scopex/internal/webauthnreg"
)

const (
	registerPasskey = "webauthn.register"
	signGrant       = "grant.sign"
	revokeGrant     = "grant.revoke"
)

type ceremony struct {
	purpose        string
	id             string
	session        authz.Hash
	grantID, keyID string
	challenge      canon.Digest
	at             time.Time
}

func ceremonyIndex(org string, c ceremony) authz.Hash {
	if c.purpose == registerPasskey {
		return authz.Digest(c.id)
	}
	return authz.Digest(stableID("ceremony", org, c.purpose, c.grantID, c.keyID))
}

// ceremonyTable keeps registrations apart, so that they never use the space
// that signing and revocation need.
func (s *Server) ceremonyTable(purpose string) *authz.Expiring[ceremony] {
	if purpose == registerPasskey {
		return s.registrations
	}
	return s.ceremonies
}

func (s *Server) giveCeremony(r *http.Request, a actor, c *ceremony) error {
	_, binding, ok, err := s.currentSession(r)
	if err != nil {
		return err
	}
	if !ok {
		return errForbidden
	}
	c.id = authz.Token()
	c.session = binding
	s.ceremonyTable(c.purpose).PutFor(a.org+"/"+a.principal, ceremonyQuota, ceremonyIndex(a.org, *c), *c, s.now(), challengeTTL)
	return nil
}

func (s *Server) takeCeremony(r *http.Request, a actor, purpose, id, grantID, keyID string) (ceremony, error) {
	_, binding, ok, err := s.currentSession(r)
	if err != nil {
		return ceremony{}, err
	}
	if !ok || !authz.ValidToken(id) {
		return ceremony{}, errForbidden
	}
	requested := ceremony{purpose: purpose, id: id, grantID: grantID, keyID: keyID}
	c, ok := s.ceremonyTable(purpose).Take(ceremonyIndex(a.org, requested), s.now(), func(c ceremony) bool {
		return c.purpose == purpose && c.grantID == grantID && c.keyID == keyID &&
			authz.Equal([]byte(c.id), []byte(id)) && authz.Equal(c.session[:], binding[:])
	})
	if !ok {
		return ceremony{}, errForbidden
	}
	return c, nil
}

type keyOwner struct {
	keyID      string
	principal  string
	credential []byte
	algorithm  sig.Algorithm
}

func (s *Server) keyOwner(ctx context.Context, org, id string) (keyOwner, error) {
	k := keyOwner{keyID: id}
	err := s.state.QueryRowContext(ctx, "SELECT principal,credential,algorithm FROM server_keys WHERE org=? AND id=?",
		org, id).Scan(&k.principal, &k.credential, &k.algorithm)
	if errors.Is(err, sql.ErrNoRows) {
		err = store.ErrNotFound
	}
	return k, err
}

func (s *Server) ownedKey(ctx context.Context, a actor, id string) (keyOwner, error) {
	if !grant.ValidID(id) {
		return keyOwner{}, errInvalid
	}
	owner, err := s.keyOwner(ctx, a.org, id)
	if err == nil && owner.principal != a.principal {
		err = store.ErrNotFound
	}
	return owner, err
}

func (s *Server) activeKey(ctx context.Context, a actor, id string) (keyOwner, store.Key, error) {
	owner, err := s.ownedKey(ctx, a, id)
	if err != nil {
		return owner, store.Key{}, err
	}
	var key store.Key
	err = s.log.View(ctx, func(r store.Reader) error {
		var err error
		key, err = r.Key(a.org, id)
		if err == nil && (key.Revocation != nil || owner.algorithm != key.Entry.Alg) {
			return store.ErrConflict
		}
		return err
	})
	return owner, key, err
}

// approvalKey is activeKey for signing a grant. A key logged as idp-admin
// vouches for that role, so its owner must still hold it. Revoking a grant
// with such a key stays possible without the role.
func (s *Server) approvalKey(ctx context.Context, a actor, id string) (keyOwner, store.Key, error) {
	owner, key, err := s.activeKey(ctx, a, id)
	if err == nil && key.Entry.Assurance == tlog.IDPAdmin && !a.admin {
		err = errAdminRole
	}
	return owner, key, err
}

type listedKey struct {
	KeyID      string               `json:"key_id"`
	Algorithm  sig.Algorithm        `json:"alg"`
	Assurance  tlog.SignerAssurance `json:"assurance"`
	Credential []byte               `json:"credential_id,omitempty"`
	Revoked    bool                 `json:"revoked"`
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, a actor) {
	ctx := r.Context()
	rows, err := s.state.QueryContext(ctx, "SELECT id,credential FROM server_keys WHERE org=? AND principal=? ORDER BY id",
		a.org, a.principal)
	if err != nil {
		failed(w, r, err)
		return
	}
	keys := make([]listedKey, 0)
	for rows.Next() {
		var key listedKey
		if err := rows.Scan(&key.KeyID, &key.Credential); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		keys = append(keys, key)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		failed(w, r, err)
		return
	}
	result := make([]listedKey, 0, len(keys))
	err = s.log.View(ctx, func(reader store.Reader) error {
		for _, k := range keys {
			key, err := reader.Key(a.org, k.KeyID)
			if errors.Is(err, store.ErrNotFound) {
				continue // Private ownership was staged but never published.
			}
			if err != nil {
				return err
			}
			k.Algorithm = key.Entry.Alg
			k.Assurance = key.Entry.Assurance
			k.Revoked = key.Revocation != nil
			result = append(result, k)
		}
		return nil
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) addRawKey(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		PublicKey []byte `json:"public_key"`
		DNSDomain string `json:"dns_domain,omitempty"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	s.addKey(w, r, a, sig.Ed25519, input.PublicKey, nil, input.DNSDomain)
}

func (s *Server) registrationOptions(w http.ResponseWriter, r *http.Request, a actor) {
	if hasBody(r) && !readJSON(w, r, &struct{}{}) {
		return
	}
	// Checked again at the enrolment. Without this check the authenticator would
	// first store a passkey that the server then refuses.
	if err := s.recentSignIn(r); err != nil {
		failed(w, r, err)
		return
	}
	c := ceremony{purpose: registerPasskey}
	rand.Read(c.challenge[:])
	if err := s.giveCeremony(r, a, &c); err != nil {
		failed(w, r, err)
		return
	}
	userHandle := canon.Sum([]byte(a.principal))
	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": c.id, "challenge": c.challenge, "user_handle": userHandle,
		"rp_id": s.webPolicy.RPID, "user_name": a.principal,
		"timeout_ms": challengeTTL.Milliseconds(),
	})
}

func (s *Server) registerKey(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		Ceremony  string `json:"ceremony_id"`
		DNSDomain string `json:"dns_domain,omitempty"`
		webauthnreg.Response
	}
	if !readJSON(w, r, &input) {
		return
	}
	c, err := s.takeCeremony(r, a, registerPasskey, input.Ceremony, "", "")
	if err != nil {
		failed(w, r, err)
		return
	}
	credential, err := webauthnreg.Register(input.Response, c.challenge, s.webPolicy)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	s.addKey(w, r, a, sig.WebAuthn, credential.PublicKey, input.Response.ID, input.DNSDomain)
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, a actor, alg sig.Algorithm, public, credential []byte, domain string) {
	fingerprint, err := sig.KeyFingerprint(alg, public)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	level := tlog.IDPMember
	if a.admin {
		level = tlog.IDPAdmin
	}
	if domain != "" {
		if err := s.checkDNS(ctx, a.org, domain, fingerprint); err != nil {
			failed(w, r, err)
			return
		}
		level = tlog.SignerDomainControl
	}
	keyID := "key-" + encodeURL(fingerprint[:])
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	if err := s.recentSignIn(r); err != nil {
		failed(w, r, err)
		return
	}
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		// Stage ownership first so a committed log entry can always be traced
		// to the enrolling principal, including across an interrupted request.
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_keys(org,id,principal,credential,algorithm)
			SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM server_keys WHERE org=? AND principal=?)<64`,
			a.org, keyID, a.principal, credential, alg, a.org, a.principal)
		if err != nil {
			return err
		}
		var principal string
		var stored []byte
		var storedAlg sig.Algorithm
		err = tx.QueryRowContext(ctx, "SELECT principal,credential,algorithm FROM server_keys WHERE org=? AND id=?",
			a.org, keyID).Scan(&principal, &stored, &storedAlg)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (principal != a.principal || storedAlg != alg ||
			!authz.Equal(stored, credential))) {
			return store.ErrConflict
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "key.add.requested", keyID)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	entry := tlog.Entry{Type: tlog.KeyAdd, OrgID: a.org, KeyID: keyID, Alg: alg,
		PublicKey: public, Assurance: level, AddedAt: s.now()}
	err = s.log.Update(ctx, func(writer store.Writer) error {
		if _, err := writer.AddKey(entry); err != nil {
			return err
		}
		_, err := s.publish(writer)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.auditCommitted(ctx, a, "key.add", keyID)
	writeJSON(w, http.StatusCreated, listedKey{KeyID: keyID, Algorithm: alg, Assurance: level, Credential: credential})
}

func (s *Server) checkDNS(ctx context.Context, org, untrustedDomain string, fingerprint canon.Digest) error {
	domain, _, err := grant.NormalizeDomain(untrustedDomain)
	if err != nil {
		return errInvalid
	}
	s.domainsMu.RLock()
	record, ok := s.domains[domain]
	s.domainsMu.RUnlock()
	if !ok || record.Entry.OrgID != org {
		return store.ErrNotFound
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	txt, err := s.resolver.LookupTXT(dnsCtx, "_scopex."+domain+".")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return errInvalid
	}
	if err != nil {
		s.logFailure(ctx, "DNS lookup at key enrolment failed", err)
		return errDNS
	}
	wanted := base64.StdEncoding.EncodeToString(fingerprint[:])
	if !slices.ContainsFunc(txt, func(record string) bool {
		value := strings.TrimPrefix(strings.TrimSpace(record), verify.DNSKeyRecordPrefix)
		return strings.TrimSpace(value) == wanted
	}) {
		return errInvalid
	}
	return nil
}

func (s *Server) revokeKey(w http.ResponseWriter, r *http.Request, a actor) {
	id := r.PathValue("key")
	if !grant.ValidID(id) {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	unlock, err := s.lockChange(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	if !a.admin {
		if _, err := s.ownedKey(ctx, a, id); err != nil {
			failed(w, r, err)
			return
		}
	}
	if err := s.audit(ctx, s.state, a, "key.revoke.requested", id); err != nil {
		failed(w, r, err)
		return
	}
	err = s.log.Update(ctx, func(writer store.Writer) error {
		key, err := writer.Key(a.org, id)
		if err != nil {
			return err
		}
		if key.Revocation != nil {
			return store.ErrConflict
		}
		entry := key.Entry
		entry.Type = tlog.KeyRevoke
		entry.RevokedAt = s.now()
		if entry.RevokedAt.Before(entry.AddedAt) {
			entry.RevokedAt = entry.AddedAt
		}
		if _, err := writer.RevokeKey(entry); err != nil {
			return err
		}
		_, err = s.publish(writer)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.auditCommitted(ctx, a, "key.revoke", id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) keyRoutes() {
	s.mux.HandleFunc("GET /v1/org/keys", s.orgRoute(false, s.listKeys))
	s.mux.HandleFunc("POST /v1/org/keys/ed25519", s.orgRoute(true, s.addRawKey))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn/options", s.orgRoute(true, s.registrationOptions))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn", s.orgRoute(true, s.registerKey))
	s.mux.HandleFunc("POST /v1/org/keys/{key}/revoke", withoutBody(s.orgRoute(true, s.revokeKey)))
}

// keySchema links each enrolled key to its owner.
const keySchema = `
CREATE TABLE IF NOT EXISTS server_keys (
	org TEXT NOT NULL,
	id TEXT NOT NULL,
	principal TEXT NOT NULL,
	credential BLOB,
	algorithm TEXT NOT NULL,
	PRIMARY KEY(org, id),
	UNIQUE(org, credential)
) STRICT;
CREATE INDEX IF NOT EXISTS server_keys_by_principal ON server_keys(org, principal);`
