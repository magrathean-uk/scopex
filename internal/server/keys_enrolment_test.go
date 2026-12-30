package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type rawKeyChallenge struct {
	CeremonyID string       `json:"ceremony_id"`
	Challenge  canon.Digest `json:"challenge"`
	Timeout    int64        `json:"timeout_ms"`
}

type rawKeyRequest struct {
	Ceremony  string `json:"ceremony_id,omitempty"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature,omitempty"`
	RoleTitle string `json:"role_title,omitempty"`
	DNSDomain string `json:"dns_domain,omitempty"`
}

func (f *httpFixture) rawKeyChallenge(c cookieHeader) rawKeyChallenge {
	f.t.Helper()
	return decodeValue[rawKeyChallenge](f.t,
		expect(f.t, f.org(c, http.MethodPost, "/v1/org/keys/ed25519/options", nil), http.StatusOK))
}

func (o rawKeyChallenge) answer(org string, private ed25519.PrivateKey) rawKeyRequest {
	public := private.Public().(ed25519.PublicKey)
	return rawKeyRequest{Ceremony: o.CeremonyID, PublicKey: public,
		Signature: ed25519.Sign(private, sig.EnrolmentMessage(fakeOrigin, org, o.Challenge[:], public))}
}

// rawKeyRequest starts an enrolment and makes the body that proves the key.
func (f *httpFixture) rawKeyRequest(c cookieHeader, private ed25519.PrivateKey, dns string) rawKeyRequest {
	f.t.Helper()
	request := f.rawKeyChallenge(c).answer(c.org, private)
	request.DNSDomain = dns
	return request
}

func (f *httpFixture) enrolRawKey(c cookieHeader, private ed25519.PrivateKey) listedKey {
	f.t.Helper()
	return decodeValue[listedKey](f.t, expect(f.t,
		f.org(c, http.MethodPost, "/v1/org/keys/ed25519", f.rawKeyRequest(c, private, "")), http.StatusCreated))
}

type passkeyRequest struct {
	registrationResponse
	RoleTitle string `json:"role_title,omitempty"`
	DNSDomain string `json:"dns_domain,omitempty"`
}

func (f *httpFixture) registrationOptions(c cookieHeader) registrationOption {
	f.t.Helper()
	return decodeValue[registrationOption](f.t,
		expect(f.t, f.org(c, http.MethodPost, "/v1/org/keys/webauthn/options", nil), http.StatusOK))
}

func (f *httpFixture) passkeyRequest(c cookieHeader, id string, flags byte) passkeyRequest {
	f.t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return passkeyRequest{registrationResponse: registration(f.t, f.registrationOptions(c), private, []byte(id), flags, fakeOrigin, "localhost")}
}

func (f *httpFixture) listKeys(c cookieHeader, params string) map[string]listedKey {
	f.t.Helper()
	keys := map[string]listedKey{}
	for _, key := range decodeValue[[]listedKey](f.t, expect(f.t, f.org(c, http.MethodGet, "/v1/org/keys"+params, nil), http.StatusOK)) {
		keys[key.KeyID] = key
	}
	return keys
}

// A public key stands in the log, so a colleague could enrol it first and keep
// its holder out.
func TestRawKeyNeedsItsPrivateKey(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Now().UTC().Truncate(time.Second)
	f.setClock(start)
	alice, second := f.signInAs("alice"), f.signInAs("alice")
	private := generateSigner(t)
	public := private.Public().(ed25519.PublicKey)
	const path = "/v1/org/keys/ed25519"
	signedOver := func(o rawKeyChallenge, origin, org string) []byte {
		return ed25519.Sign(private, sig.EnrolmentMessage(origin, org, o.Challenge[:], public))
	}
	before := f.head()
	for _, test := range []struct {
		name   string
		change func(rawKeyChallenge, *rawKeyRequest)
		status int
		code   string
	}{
		{"no signature", func(_ rawKeyChallenge, r *rawKeyRequest) { r.Signature = nil }, http.StatusBadRequest, "key_proof_invalid"},
		{"another key signs", func(o rawKeyChallenge, r *rawKeyRequest) {
			r.Signature = ed25519.Sign(generateSigner(t), sig.EnrolmentMessage(fakeOrigin, alice.org, o.Challenge[:], public))
		}, http.StatusBadRequest, "key_proof_invalid"},
		{"another server", func(o rawKeyChallenge, r *rawKeyRequest) {
			r.Signature = signedOver(o, "https://other.example.test", alice.org)
		}, http.StatusBadRequest, "key_proof_invalid"},
		{"another organisation", func(o rawKeyChallenge, r *rawKeyRequest) {
			r.Signature = signedOver(o, fakeOrigin, "org-other")
		}, http.StatusBadRequest, "key_proof_invalid"},
		{"no ceremony", func(_ rawKeyChallenge, r *rawKeyRequest) { r.Ceremony = "" }, http.StatusConflict, "ceremony_expired"},
		{"ceremony of another session", func(_ rawKeyChallenge, r *rawKeyRequest) {
			*r = f.rawKeyRequest(second, private, "")
		}, http.StatusConflict, "ceremony_expired"},
		{"ceremony of a passkey", func(_ rawKeyChallenge, r *rawKeyRequest) {
			o := f.registrationOptions(alice)
			*r = rawKeyChallenge{CeremonyID: o.CeremonyID, Challenge: o.Challenge}.answer(alice.org, private)
		}, http.StatusConflict, "ceremony_expired"},
		{"expired ceremony", func(rawKeyChallenge, *rawKeyRequest) {
			f.setClock(start.Add(challengeTTL + time.Second))
		}, http.StatusConflict, "ceremony_expired"},
	} {
		f.setClock(start)
		options := f.rawKeyChallenge(alice)
		request := options.answer(alice.org, private)
		test.change(options, &request)
		w := f.org(alice, http.MethodPost, path, request)
		if w.Code != test.status || !strings.Contains(w.Body.String(), test.code) {
			t.Errorf("%s: HTTP %d %s", test.name, w.Code, w.Body)
		}
	}
	f.setClock(start)
	options := f.rawKeyChallenge(alice)
	wrong := options.answer(alice.org, private)
	wrong.Signature = make([]byte, ed25519.SignatureSize)
	expectCode(t, f.org(alice, http.MethodPost, path, wrong), http.StatusBadRequest, "key_proof_invalid")
	expectCode(t, f.org(alice, http.MethodPost, path, options.answer(alice.org, private)), http.StatusConflict, "ceremony_expired")
	if f.head().Checkpoint != before.Checkpoint {
		t.Fatal("a refused key reached the log")
	}

	// What an enrolment left behind before it reached the log does not keep the
	// holder of the key out.
	f.exec(`INSERT INTO server_keys(org,id,principal,credential,algorithm) VALUES (?,?,'principal-x',NULL,'ed25519')`,
		alice.org, "key-"+encodeURL(fingerprintOf(public)))
	if key := f.enrolRawKey(alice, private); !key.AddedAt.Equal(start) || key.Storage != "" {
		t.Fatalf("unexpected key %+v", key)
	}
	amir := f.signInAs("amir")
	expectCode(t, f.org(amir, http.MethodPost, path, f.rawKeyRequest(amir, private, "")), http.StatusConflict, "conflict")
}

func fingerprintOf(public ed25519.PublicKey) []byte {
	digest := canon.Sum(public)
	return digest[:]
}

func TestAdministratorSeesWhoHoldsEachKey(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member, other := f.signInAs("alice"), f.signInAs("member"), f.signInAs("other")
	own := f.enrolRawKey(alice, generateSigner(t))
	request := f.passkeyRequest(member, "member credential", 0x45)
	request.RoleTitle = "Head of Security"
	theirs := decodeValue[listedKey](t, expect(t, f.org(member, http.MethodPost, "/v1/org/keys/webauthn", request), http.StatusCreated))
	foreign := f.enrolRawKey(other, generateSigner(t))
	expect(t, f.org(member, http.MethodPost, "/v1/org/keys/"+theirs.KeyID+"/revoke", nil), http.StatusOK)

	all := f.listKeys(alice, "?all=true")
	if len(all) != 2 || all[own.KeyID].OwnerLabel != "alice@one.example.test" || all[own.KeyID].Revoked {
		t.Fatalf("unexpected list %+v", all)
	}
	got := all[theirs.KeyID]
	if got.OwnerLabel != "member@one.example.test" || !got.Revoked || got.Assurance != tlog.IDPMember ||
		got.RoleTitle != "Head of Security" || !got.AddedAt.Equal(theirs.AddedAt) || got.AddedAt.IsZero() {
		t.Fatalf("unexpected key of the member %+v", got)
	}
	if got.Credential != nil {
		t.Error("the administrator sees the credential ID of a colleague's passkey")
	}
	if _, listed := all[foreign.KeyID]; listed {
		t.Error("the list holds a key of another organisation")
	}

	expectCode(t, f.org(member, http.MethodGet, "/v1/org/keys?all=true", nil), http.StatusForbidden, "admin_role_required")
	mine := f.listKeys(member, "")
	if len(mine) != 1 || mine[theirs.KeyID].OwnerLabel != "" || string(mine[theirs.KeyID].Credential) != "member credential" {
		t.Fatalf("unexpected own keys %+v", mine)
	}
	for _, params := range []string{"?all=false", "?all=", "?other=1"} {
		expect(t, f.org(alice, http.MethodGet, "/v1/org/keys"+params, nil), http.StatusBadRequest)
	}
	for i := range f.head().Size {
		leaf := expect(t, f.call(http.MethodGet, fmt.Sprintf("/v1/log/entries/%d", i), nil, nil, nil), http.StatusOK)
		if strings.Contains(string(leaf), "@") {
			t.Fatal("the public log holds an address")
		}
	}
}

func TestPasskeyListTellsWhereTheKeyIs(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir := f.signInAs("alice"), f.signInAs("amir")
	register := func(id string, flags byte) listedKey {
		t.Helper()
		return decodeValue[listedKey](t, expect(t,
			f.org(alice, http.MethodPost, "/v1/org/keys/webauthn", f.passkeyRequest(alice, id, flags)), http.StatusCreated))
	}
	bound, eligible, synced := register("bound", 0x45), register("eligible", 0x4d), register("synced", 0x5d)
	listed := f.listKeys(alice, "")
	for _, test := range []struct {
		key  listedKey
		want string
	}{{bound, "device-bound"}, {eligible, "synced"}, {synced, "synced"}} {
		if test.key.Storage != test.want || listed[test.key.KeyID].Storage != test.want {
			t.Errorf("%s: enrolled as %q, listed as %q, want %q", test.key.Credential, test.key.Storage, listed[test.key.KeyID].Storage, test.want)
		}
	}

	// An authenticator replaces a passkey of the same user that is not excluded.
	excluded := func(c cookieHeader) string {
		var ids []string
		for _, id := range f.registrationOptions(c).Exclude {
			ids = append(ids, string(id))
		}
		slices.Sort(ids)
		return strings.Join(ids, " ")
	}
	if got := excluded(alice); got != "bound eligible synced" {
		t.Errorf("excluded: %q", got)
	}
	expect(t, f.org(alice, http.MethodPost, "/v1/org/keys/"+eligible.KeyID+"/revoke", nil), http.StatusOK)
	if got := excluded(alice); got != "bound synced" {
		t.Errorf("excluded after a revocation: %q", got)
	}
	if got := excluded(amir); got != "" {
		t.Errorf("a colleague's passkeys are excluded: %q", got)
	}

	// Passkeys from before the flags were kept are not called device-bound.
	f.exec(`DELETE FROM server_passkey_flags`)
	if got := f.listKeys(alice, "")[bound.KeyID].Storage; got != "" {
		t.Errorf("storage without a record: %q", got)
	}
}

func TestEnrolmentFields(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.signInAs("alice")
	passkey := f.passkeyRequest(alice, "titled", 0x45)
	raw := f.rawKeyRequest(alice, generateSigner(t), "")

	// The fingerprint of a passkey is not known before its enrolment.
	withDomain := passkey
	withDomain.DNSDomain = "one.example.test"
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/keys/webauthn", withDomain), http.StatusBadRequest, "dns_domain_needs_raw_key")

	for _, title := range []string{strings.Repeat("x", maxRoleTitle+1), "Head\nof IT", "Head\u202eof IT"} {
		passkey.RoleTitle, raw.RoleTitle = title, title
		expectCode(t, f.org(alice, http.MethodPost, "/v1/org/keys/webauthn", passkey), http.StatusBadRequest, "invalid_request")
		expectCode(t, f.org(alice, http.MethodPost, "/v1/org/keys/ed25519", raw), http.StatusBadRequest, "invalid_request")
	}
	// None of these used up the ceremony.
	passkey.RoleTitle, raw.RoleTitle = strings.Repeat("\u00fc", maxRoleTitle), "Release automation"
	for path, body := range map[string]any{"webauthn": passkey, "ed25519": raw} {
		key := decodeValue[listedKey](t, expect(t, f.org(alice, http.MethodPost, "/v1/org/keys/"+path, body), http.StatusCreated))
		entry, err := tlog.DecodeEntry(expect(t,
			f.call(http.MethodGet, fmt.Sprintf("/v1/log/entries/%d", f.head().Size-1), nil, nil, nil), http.StatusOK))
		if err != nil || entry.KeyID != key.KeyID || entry.RoleTitle == "" || entry.RoleTitle != key.RoleTitle {
			t.Errorf("%s: role title %q in the log, %q in the answer, error %v", path, entry.RoleTitle, key.RoleTitle, err)
		}
	}
}

// Whoever revokes a key can check that the log holds the revocation.
func TestKeyRevocationIsProved(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member := f.signInAs("alice"), f.signInAs("member")
	key := f.enrolRawKey(member, generateSigner(t))
	path := "/v1/org/keys/" + key.KeyID + "/revoke"
	var size int64
	for _, caller := range []cookieHeader{alice, member} {
		got := decodeValue[keyRevocation](t, expect(t, f.org(caller, http.MethodPost, path, nil), http.StatusOK))
		head, err := tlog.VerifyCheckpoint([]byte(got.Checkpoint), f.config.LogOrigin, f.app.signer.VerifierKey())
		if err != nil {
			t.Fatal(err)
		}
		if err := tlog.VerifyInclusion(head, got.Entry, got.Proof); err != nil {
			t.Fatal(err)
		}
		if got.Entry.Type != tlog.KeyRevoke || got.Entry.OrgID != alice.org || got.Entry.KeyID != key.KeyID {
			t.Fatalf("proof of another entry %+v", got.Entry)
		}
		// The second caller gets the same proof and adds nothing.
		if size != 0 && f.head().Size != size {
			t.Fatal("a repeated revocation changed the log")
		}
		size = f.head().Size
	}
	expect(t, f.org(alice, http.MethodPost, "/v1/org/keys/key-unknown/revoke", nil), http.StatusNotFound)
}

// seedKeys publishes n keys of a member in one step.
func (f *httpFixture) seedKeys(org, principal string, n int, added time.Time, revoked bool) {
	f.t.Helper()
	entries := make([]tlog.Entry, n)
	for i := range entries {
		public := generateSigner(f.t).Public().(ed25519.PublicKey)
		entries[i] = tlog.Entry{Type: tlog.KeyAdd, OrgID: org, KeyID: "key-" + encodeURL(fingerprintOf(public)),
			Alg: sig.Ed25519, PublicKey: public, Assurance: tlog.IDPMember, AddedAt: added}
		f.exec(`INSERT INTO server_keys(org,id,principal,credential,algorithm) VALUES (?,?,?,NULL,'ed25519')`, org, entries[i].KeyID, principal)
	}
	f.app.writes.Lock()
	defer f.app.writes.Unlock()
	err := f.app.appendLog(f.t.Context(), func(w store.Writer) error {
		for _, entry := range entries {
			if _, err := w.AddKey(entry); err != nil {
				return err
			}
			if revoked {
				entry.Type, entry.RevokedAt = tlog.KeyRevoke, entry.AddedAt
				if _, err := w.RevokeKey(entry); err != nil {
					return err
				}
			}
		}
		return nil
	}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
}

// Without the index on the principal, a member's list reads the keys of the
// whole organisation.
func TestOwnKeysAreFoundByPrincipal(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member := f.signInAs("alice"), f.signInAs("member")
	self, other := f.memberNamed(alice, "alice@one.example.test"), f.memberNamed(alice, "member@one.example.test")
	now := time.Now().UTC().Truncate(time.Second)
	f.seedKeys(alice.org, self.Principal, 3, now, false)
	f.seedKeys(alice.org, other.Principal, 4, now, false)

	for _, test := range []struct {
		caller cookieHeader
		params string
		want   int
	}{{alice, "", 3}, {member, "", 4}, {alice, "?all=true", 7}} {
		keys := decodeValue[[]listedKey](t, expect(t, f.org(test.caller, http.MethodGet, "/v1/org/keys"+test.params, nil), http.StatusOK))
		if len(keys) != test.want || !slices.IsSortedFunc(keys, func(a, b listedKey) int { return strings.Compare(a.KeyID, b.KeyID) }) {
			t.Errorf("%q lists %d keys, want %d in the order of their IDs", test.params, len(keys), test.want)
		}
	}

	statement, args := keysQuery(actor{org: alice.org, principal: self.Principal}, false)
	rows, err := f.app.state.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+statement, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var step string
		if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, step)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan, "SEARCH k USING INDEX server_keys_by_principal (org=? AND principal=?)") {
		t.Errorf("the keys are not found by their principal: %q", plan)
	}
}

func TestKeyLimits(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member := f.signInAs("alice"), f.signInAs("member")
	now := time.Now().UTC().Truncate(time.Second)
	refused := func(c cookieHeader) {
		t.Helper()
		// Before the authenticator makes a passkey.
		for _, kind := range []string{"webauthn", "ed25519"} {
			expectCode(t, f.org(c, http.MethodPost, "/v1/org/keys/"+kind+"/options", nil), http.StatusTooManyRequests, "quota_exceeded")
		}
	}

	principal := f.memberNamed(alice, "alice@one.example.test").Principal
	f.seedKeys(alice.org, principal, maxKeys-1, now.Add(-48*time.Hour), false)
	late := f.rawKeyRequest(alice, generateSigner(t), "")
	last := f.enrolRawKey(alice, generateSigner(t))
	refused(alice)
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/keys/ed25519", late), http.StatusTooManyRequests, "quota_exceeded")
	expect(t, f.org(alice, http.MethodPost, "/v1/org/keys/"+last.KeyID+"/revoke", nil), http.StatusOK)
	f.enrolRawKey(alice, generateSigner(t))

	// Revoked keys do not count, but enrolling and revoking in turn has a limit.
	principal = f.memberNamed(alice, "member@one.example.test").Principal
	f.seedKeys(alice.org, principal, maxKeysPerDay, now.Add(-25*time.Hour), true)
	f.enrolRawKey(member, generateSigner(t))
	f.seedKeys(alice.org, principal, maxKeysPerDay-1, now, true)
	refused(member)
}

func TestCeremonyFloodStaysWithItsOrganisation(t *testing.T) {
	f := newServer(t, nil, Options{})
	// Tables that the flood would fill if only its members had a quota.
	f.app.registrations = authz.NewExpiring[ceremony](orgCeremonyQuota + 8)
	f.app.ceremonies = authz.NewExpiring[ceremony](orgCeremonyQuota + 8)
	x := issueOne(t, f)
	revocation := decodeValue[signOptionsResponse](t, expect(t, f.org(x.org, http.MethodPost,
		"/v1/org/grants/"+x.grant.GrantID+"/revoke/options", keySelection{x.key.KeyID}), http.StatusOK))
	private := generateSigner(t)
	enrolment := f.rawKeyRequest(x.org, private, "")

	r := httptest.NewRequest(http.MethodPost, fakeOrigin+"/", nil)
	other := f.signInAs("other")
	r.AddCookie(other.cookie)
	// One member stops at its own quota, long before its organisation's.
	for range 2 * ceremonyQuota {
		expect(t, f.org(other, http.MethodPost, "/v1/org/keys/webauthn/options", nil), http.StatusOK)
	}
	if n := f.app.registrations.Len(); n != ceremonyQuota+1 {
		t.Fatalf("one member holds %d registrations", n-1)
	}
	for i := range 2 * orgCeremonyQuota {
		a := actor{org: other.org, principal: fmt.Sprintf("principal-%d", i/ceremonyQuota)}
		for _, c := range []ceremony{{purpose: registerPasskey}, {purpose: revokeGrant, grantID: fmt.Sprintf("grant-%d", i), keyID: "key-x"}} {
			if err := f.app.giveCeremony(r, a, &c); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, table := range map[string]*authz.Expiring[ceremony]{"registrations": f.app.registrations, "ceremonies": f.app.ceremonies} {
		if n := table.Len(); n != orgCeremonyQuota+1 {
			t.Errorf("%s holds %d entries", name, n)
		}
	}
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/keys/ed25519", enrolment), http.StatusCreated)
	f.finishRevocation(x.org, x.private, x.key.KeyID, x.grant.GrantID, revocation)
}
