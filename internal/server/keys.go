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
	"github.com/magrathean-uk/scopex/internal/bundle"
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
	registerRawKey  = "ed25519.register"
	signGrant       = "grant.sign"
	revokeGrant     = "grant.revoke"

	// orgCeremonyQuota bounds the live ceremonies of one organisation in each
	// table, so that the accounts of one tenant cannot fill it together.
	orgCeremonyQuota = 256

	// maxKeys bounds the keys of one member that are not revoked. Revoked keys do
	// not count, so maxKeysPerDay keeps a member who enrols and revokes in turn
	// from filling the public log.
	maxKeys       = 64
	maxKeysPerDay = 128

	maxRoleTitle = 120 // as in tlog.Entry
)

var (
	// errCeremonyExpired also covers a ceremony that was replaced or never
	// started. In each case the person starts again.
	errCeremonyExpired = refusal{http.StatusConflict, "ceremony_expired"}
	// The DNS record names the key's fingerprint, and a passkey only comes into
	// being during its enrolment.
	errDomainNeedsRawKey = refusal{http.StatusBadRequest, "dns_domain_needs_raw_key"}
)

type ceremony struct {
	purpose        string
	id             string
	session        authz.Hash
	grantID, keyID string
	challenge      canon.Digest
	at             time.Time
}

func isEnrolment(purpose string) bool {
	return purpose == registerPasskey || purpose == registerRawKey
}

func ceremonyIndex(org string, c ceremony) authz.Hash {
	if isEnrolment(c.purpose) {
		return authz.Digest(c.id)
	}
	return authz.Digest(stableID("ceremony", org, c.purpose, c.grantID, c.keyID))
}

// ceremonyTable keeps registrations apart, so that they never use the space
// that signing and revocation need.
func (s *Server) ceremonyTable(purpose string) *authz.Expiring[ceremony] {
	if isEnrolment(purpose) {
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
		return errSessionEnded
	}
	c.id = authz.Token()
	c.session = binding
	owners := []authz.Owner{{Name: a.org + "/" + a.principal, Quota: ceremonyQuota}, {Name: a.org, Quota: orgCeremonyQuota}}
	s.ceremonyTable(c.purpose).PutForAll(owners, ceremonyIndex(a.org, *c), *c, s.now(), challengeTTL)
	return nil
}

func (s *Server) takeCeremony(r *http.Request, a actor, purpose, id, grantID, keyID string) (ceremony, error) {
	_, binding, ok, err := s.currentSession(r)
	if err != nil {
		return ceremony{}, err
	}
	if !ok {
		return ceremony{}, errSessionEnded
	}
	requested := ceremony{purpose: purpose, id: id, grantID: grantID, keyID: keyID}
	c, ok := s.ceremonyTable(purpose).Take(ceremonyIndex(a.org, requested), s.now(), func(c ceremony) bool {
		return c.purpose == purpose && c.grantID == grantID && c.keyID == keyID &&
			authz.Equal([]byte(c.id), []byte(id)) && authz.Equal(c.session[:], binding[:])
	})
	if !ok {
		return ceremony{}, errCeremonyExpired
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
	RoleTitle  string               `json:"role_title,omitempty"`
	Storage    string               `json:"storage,omitempty"`
	AddedAt    time.Time            `json:"added_at"`
	Credential []byte               `json:"credential_id,omitempty"`
	Revoked    bool                 `json:"revoked"`
	OwnerLabel string               `json:"owner_label,omitempty"`
}

// passkeyStorage says whether a passkey can leave its authenticator. This is
// the authenticator's own statement. It is empty for a raw key and for a
// passkey that was enrolled before the server kept the flags.
func passkeyStorage(backupEligible sql.NullBool) string {
	switch {
	case !backupEligible.Valid:
		return ""
	case backupEligible.Bool:
		return "synced"
	}
	return "device-bound"
}

// keysQuery selects the caller's own keys or all keys of the organisation. For
// the caller's own it names the index, because SQLite otherwise prefers the
// primary key, which saves a sort but reads every key of the organisation.
func keysQuery(a actor, all bool) (string, []any) {
	index, owner, args := "", "", []any{a.org}
	if !all {
		index, owner, args = "INDEXED BY server_keys_by_principal", "AND k.principal=?", append(args, a.principal)
	}
	return `SELECT k.id,k.principal,k.credential,f.backup_eligible,COALESCE(m.label,'')
		FROM server_keys AS k ` + index + ` LEFT JOIN server_passkey_flags AS f ON f.org=k.org AND f.id=k.id
		LEFT JOIN server_members AS m ON m.org=k.org AND m.principal=k.principal
		WHERE k.org=? ` + owner + ` ORDER BY k.id`, args
}

// listKeys lists the caller's own keys, or for an administrator who asks for it
// all keys of the organisation with the account that holds each. The credential
// ID of a passkey stays with its owner.
func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, a actor) {
	q, err := query(r, "all")
	all := q.Has("all")
	if err != nil || (all && q.Get("all") != "true") {
		failed(w, r, errInvalid)
		return
	}
	if all && !a.admin {
		failed(w, r, errAdminRole)
		return
	}
	ctx := r.Context()
	statement, args := keysQuery(a, all)
	rows, err := s.state.QueryContext(ctx, statement, args...)
	if err != nil {
		failed(w, r, err)
		return
	}
	keys := make([]listedKey, 0)
	for rows.Next() {
		var key listedKey
		var principal, label string
		var eligible sql.NullBool
		if err := rows.Scan(&key.KeyID, &principal, &key.Credential, &eligible, &label); err != nil {
			rows.Close()
			failed(w, r, err)
			return
		}
		key.Storage = passkeyStorage(eligible)
		if principal != a.principal {
			key.Credential = nil
		}
		if all {
			key.OwnerLabel = label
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
			k.RoleTitle = key.Entry.RoleTitle
			k.AddedAt = key.Entry.AddedAt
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

// checkKeyQuota counts published keys only: the log and the private tables are
// in one database.
func (s *Server) checkKeyQuota(ctx context.Context, a actor) error {
	var live, today int
	err := s.state.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE p.revoke_idx IS NULL),
		count(*) FILTER (WHERE json_extract(CAST(l.body AS TEXT),'$.added_at')>?)
		FROM server_keys AS k JOIN signer_keys AS p ON p.org_id=k.org AND p.key_id=k.id JOIN leaves AS l ON l.idx=p.add_idx
		WHERE k.org=? AND k.principal=?`, s.now().Add(-24*time.Hour).Format(time.RFC3339), a.org, a.principal).Scan(&live, &today)
	if err == nil && (live >= maxKeys || today >= maxKeysPerDay) {
		err = errQuota
	}
	return err
}

// startEnrolment gives out the challenge for a new key. The enrolment checks the
// sign-in and the quota again. They are checked here as well because otherwise an
// authenticator would first store a passkey that the server then refuses.
func (s *Server) startEnrolment(w http.ResponseWriter, r *http.Request, a actor, purpose string) (ceremony, bool) {
	c := ceremony{purpose: purpose}
	if hasBody(r) && !readJSON(w, r, &struct{}{}) {
		return c, false
	}
	err := s.recentSignIn(r)
	if err == nil {
		err = s.checkKeyQuota(r.Context(), a)
	}
	if err == nil {
		rand.Read(c.challenge[:])
		err = s.giveCeremony(r, a, &c)
	}
	if err != nil {
		failed(w, r, err)
		return c, false
	}
	return c, true
}

func (s *Server) rawKeyOptions(w http.ResponseWriter, r *http.Request, a actor) {
	if c, ok := s.startEnrolment(w, r, a, registerRawKey); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"ceremony_id": c.id, "challenge": c.challenge, "timeout_ms": challengeTTL.Milliseconds(),
		})
	}
}

func (s *Server) registrationOptions(w http.ResponseWriter, r *http.Request, a actor) {
	c, ok := s.startEnrolment(w, r, a, registerPasskey)
	if !ok {
		return
	}
	held, err := s.livePasskeys(r.Context(), a)
	if err != nil {
		failed(w, r, err)
		return
	}
	userHandle := canon.Sum([]byte(a.principal))
	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": c.id, "challenge": c.challenge, "user_handle": userHandle,
		"rp_id": s.webPolicy.RPID, "user_name": a.principal,
		"timeout_ms": challengeTTL.Milliseconds(), "exclude_credentials": held,
	})
}

// livePasskeys returns the credential IDs that a new registration must exclude.
// All passkeys of a member share one user handle, so an authenticator that holds
// one of them would replace it.
func (s *Server) livePasskeys(ctx context.Context, a actor) ([][]byte, error) {
	rows, err := s.state.QueryContext(ctx, `SELECT k.credential FROM server_keys AS k
		JOIN signer_keys AS p ON p.org_id=k.org AND p.key_id=k.id
		WHERE k.org=? AND k.principal=? AND k.credential IS NOT NULL AND p.revoke_idx IS NULL ORDER BY p.add_idx`, a.org, a.principal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	held := make([][]byte, 0)
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		held = append(held, id)
	}
	return held, rows.Err()
}

type newKey struct {
	algorithm  sig.Algorithm
	public     []byte
	level      tlog.SignerAssurance
	roleTitle  string
	credential *webauthnreg.Credential // of a passkey
	id         []byte                  // credential ID of a passkey
}

func signerLevel(a actor) tlog.SignerAssurance {
	if a.admin {
		return tlog.IDPAdmin
	}
	return tlog.IDPMember
}

func validRoleTitle(title string) bool {
	return grant.ValidText(title, maxRoleTitle, false) && !strings.ContainsFunc(title, grant.Disguised)
}

// lockEnrolment is lockChange for a route that adds a key. A key outlives the
// session, so a stolen older session must not add one.
func (s *Server) lockEnrolment(r *http.Request, a actor) (unlock func(), err error) {
	unlock, err = s.lockChange(r, a)
	if err != nil {
		return nil, err
	}
	if err := s.recentSignIn(r); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// addRawKey enrols an Ed25519 key for the holder of its private key. A public
// key is in the log once it is enrolled anywhere, so it proves nothing.
func (s *Server) addRawKey(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		Ceremony  string `json:"ceremony_id"`
		PublicKey []byte `json:"public_key"`
		Signature []byte `json:"signature"`
		RoleTitle string `json:"role_title,omitempty"`
		DNSDomain string `json:"dns_domain,omitempty"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	fingerprint, err := sig.KeyFingerprint(sig.Ed25519, input.PublicKey)
	if err != nil || !validRoleTitle(input.RoleTitle) {
		failed(w, r, errInvalid)
		return
	}
	k := newKey{algorithm: sig.Ed25519, public: input.PublicKey, level: signerLevel(a), roleTitle: input.RoleTitle}
	// The lookup can be slow, so it comes before the lock. It does not use up the
	// ceremony, so the request can be repeated when the record appears.
	if input.DNSDomain != "" {
		if err := s.checkDNS(r.Context(), a.org, input.DNSDomain, fingerprint); err != nil {
			failed(w, r, err)
			return
		}
		k.level = tlog.SignerDomainControl
	}
	unlock, err := s.lockEnrolment(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
	c, err := s.takeCeremony(r, a, registerRawKey, input.Ceremony, "", "")
	if err != nil {
		failed(w, r, err)
		return
	}
	message := sig.EnrolmentMessage(s.cfg.PublicOrigin, a.org, c.challenge[:], input.PublicKey)
	if !sig.VerifyEd25519(input.PublicKey, message, input.Signature) {
		failed(w, r, errKeyProof)
		return
	}
	s.addKey(w, r, a, k)
}

func (s *Server) registerKey(w http.ResponseWriter, r *http.Request, a actor) {
	var input struct {
		Ceremony  string `json:"ceremony_id"`
		RoleTitle string `json:"role_title,omitempty"`
		DNSDomain string `json:"dns_domain,omitempty"`
		webauthnreg.Response
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.DNSDomain != "" {
		failed(w, r, errDomainNeedsRawKey)
		return
	}
	if !validRoleTitle(input.RoleTitle) {
		failed(w, r, errInvalid)
		return
	}
	unlock, err := s.lockEnrolment(r, a)
	if err != nil {
		failed(w, r, err)
		return
	}
	defer unlock()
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
	s.addKey(w, r, a, newKey{algorithm: sig.WebAuthn, public: credential.PublicKey, level: signerLevel(a),
		roleTitle: input.RoleTitle, credential: &credential, id: input.Response.ID})
}

// addKey stores and publishes a key whose holder has proved it. The caller has
// called lockEnrolment.
func (s *Server) addKey(w http.ResponseWriter, r *http.Request, a actor, k newKey) {
	fingerprint, err := sig.KeyFingerprint(k.algorithm, k.public)
	if err != nil {
		failed(w, r, errInvalid)
		return
	}
	ctx := r.Context()
	if err := s.checkKeyQuota(ctx, a); err != nil {
		failed(w, r, err)
		return
	}
	keyID := "key-" + encodeURL(fingerprint[:])
	var eligible sql.NullBool
	err = transact(ctx, s.state, func(tx *sql.Tx) error {
		// A row without a leaf is left over from a write that failed, because no
		// other enrolment runs under this lock. It must not hold a key for good.
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_keys WHERE org=? AND NOT EXISTS
			(SELECT 1 FROM signer_keys WHERE org_id=server_keys.org AND key_id=server_keys.id)`, a.org); err != nil {
			return err
		}
		// Stage ownership first so a committed log entry can always be traced
		// to the enrolling principal, including across an interrupted request.
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_keys(org,id,principal,credential,algorithm) VALUES (?,?,?,?,?)`,
			a.org, keyID, a.principal, k.id, k.algorithm)
		if err := affected(result, err); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return store.ErrConflict // The key or the credential is enrolled already.
			}
			return err
		}
		if k.credential != nil {
			eligible = sql.NullBool{Bool: k.credential.BackupEligible, Valid: true}
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_passkey_flags(org,id,backup_eligible,backed_up) VALUES (?,?,?,?)`,
				a.org, keyID, k.credential.BackupEligible, k.credential.BackedUp); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, a, "key.add.requested", keyID)
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	entry := tlog.Entry{Type: tlog.KeyAdd, OrgID: a.org, KeyID: keyID, Alg: k.algorithm,
		PublicKey: k.public, Assurance: k.level, RoleTitle: k.roleTitle, AddedAt: s.now()}
	err = s.appendLog(ctx, func(writer store.Writer) error {
		_, err := writer.AddKey(entry)
		return err
	}, nil)
	if err != nil {
		failed(w, r, err)
		return
	}
	s.auditCommitted(ctx, a, "key.add", keyID)
	writeJSON(w, http.StatusCreated, listedKey{KeyID: keyID, Algorithm: k.algorithm, Assurance: k.level,
		RoleTitle: k.roleTitle, Storage: passkeyStorage(eligible), AddedAt: entry.AddedAt, Credential: k.id})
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

// keyRevocation proves that the log holds the revocation of a key.
type keyRevocation struct {
	bundle.EntryProof
	Checkpoint string `json:"checkpoint"`
}

func proveKeyRevocation(reader store.Reader, cp store.Checkpoint, revocation *store.Record) (keyRevocation, error) {
	proof, err := tlog.ProveInclusion(reader, cp.Head.Size, revocation.Index)
	return keyRevocation{bundle.EntryProof{Entry: revocation.Entry, Proof: proof}, string(cp.Signed)}, err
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
	var result keyRevocation
	revoked := false
	err = s.log.View(ctx, func(reader store.Reader) error {
		key, err := reader.Key(a.org, id)
		if err != nil || key.Revocation == nil {
			return err
		}
		// Whoever lost the first answer gets the proof again.
		revoked = true
		cp, err := s.signer.CheckHead(reader)
		if err != nil {
			return err
		}
		result, err = proveKeyRevocation(reader, cp, key.Revocation)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	if revoked {
		writeJSON(w, http.StatusOK, result)
		return
	}
	if err := s.audit(ctx, s.state, a, "key.revoke.requested", id); err != nil {
		failed(w, r, err)
		return
	}
	err = s.appendLog(ctx, func(writer store.Writer) error {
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
		_, err = writer.RevokeKey(entry)
		return err
	}, func(reader store.Reader, cp store.Checkpoint) error {
		key, err := reader.Key(a.org, id)
		if err != nil {
			return err
		}
		result, err = proveKeyRevocation(reader, cp, key.Revocation)
		return err
	})
	if err != nil {
		failed(w, r, err)
		return
	}
	s.auditCommitted(ctx, a, "key.revoke", id)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) keyRoutes() {
	s.mux.HandleFunc("GET /v1/org/keys", s.orgRoute(false, s.listKeys))
	s.mux.HandleFunc("POST /v1/org/keys/ed25519/options", s.orgRoute(true, s.rawKeyOptions))
	s.mux.HandleFunc("POST /v1/org/keys/ed25519", s.orgRoute(true, s.addRawKey))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn/options", s.orgRoute(true, s.registrationOptions))
	s.mux.HandleFunc("POST /v1/org/keys/webauthn", s.orgRoute(true, s.registerKey))
	s.mux.HandleFunc("POST /v1/org/keys/{key}/revoke", withoutBody(s.orgRoute(true, s.revokeKey)))
}

// keySchema links each enrolled key to its owner. The backup flags are what the
// authenticator said when the passkey was made.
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
CREATE INDEX IF NOT EXISTS server_keys_by_principal ON server_keys(org, principal);
CREATE TABLE IF NOT EXISTS server_passkey_flags (
	org TEXT NOT NULL,
	id TEXT NOT NULL,
	backup_eligible INTEGER NOT NULL CHECK(backup_eligible IN (0, 1)),
	backed_up INTEGER NOT NULL CHECK(backed_up IN (0, 1)),
	PRIMARY KEY(org, id),
	FOREIGN KEY(org, id) REFERENCES server_keys(org, id) ON DELETE CASCADE
) STRICT;`
