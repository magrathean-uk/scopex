// Package logtest makes signed logs for tests.
package logtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	Origin = "test.log"
	OrgID  = "test"
	Target = "app.example.test"
)

var Time = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// Log is a database of its own with a signer. Its keys sign for OrgID.
type Log struct {
	Path   string
	Store  *store.SQLite
	Signer *logsign.Signer
	keys   map[string]ed25519.PrivateKey
}

// New makes an empty log without a checkpoint.
func New(t testing.TB) *Log {
	t.Helper()
	private, _, err := tlog.GenerateKey(Origin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := logsign.New(Origin, private)
	if err != nil {
		t.Fatal(err)
	}
	l := &Log{Path: filepath.Join(t.TempDir(), "log.sqlite"), Signer: signer, keys: make(map[string]ed25519.PrivateKey)}
	l.Store, err = store.OpenSQLite(context.Background(), l.Path, store.Create)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Store.Close() })
	return l
}

// Append applies each change in a transaction and with a checkpoint of its own.
func (l *Log) Append(t testing.TB, at time.Time, changes ...func(store.Writer) error) (cp store.Checkpoint) {
	t.Helper()
	for _, change := range changes {
		if err := l.Store.Update(context.Background(), func(w store.Writer) (err error) {
			cp, err = l.Signer.Append(w, at, change)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return cp
}

// Exec changes rows as another program with access to the file would.
func (l *Log) Exec(t testing.TB, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", l.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func Register(orgID, domain string) func(store.Writer) error {
	return func(w store.Writer) error {
		evidence := []byte("identity evidence of " + orgID)
		_, err := w.RegisterOrg(tlog.Entry{Type: tlog.OrgRegister, OrgID: orgID, Domains: []string{domain},
			Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(evidence)}, evidence)
		return err
	}
}

func (l *Log) AddKey(t testing.TB, id string) func(store.Writer) error {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l.keys[id] = private
	return func(w store.Writer) error {
		_, err := w.AddKey(tlog.Entry{Type: tlog.KeyAdd, OrgID: OrgID, KeyID: id, PublicKey: public,
			Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: Time})
		return err
	}
}

func (l *Log) RevokeKey(id string, at time.Time) func(store.Writer) error {
	return func(w store.Writer) error {
		key, err := w.Key(OrgID, id)
		if err != nil {
			return err
		}
		entry := key.Entry
		entry.Type, entry.RevokedAt = tlog.KeyRevoke, at
		_, err = w.RevokeKey(entry)
		return err
	}
}

// Issue makes a grant for Target, signed by one key.
func (l *Log) Issue(t testing.TB, keyID string) (grant.Grant, func(store.Writer) error) {
	t.Helper()
	g, err := grant.New(grant.Grant{LogOrigin: Origin, OrgID: OrgID, OrgDomains: []string{"example.test"},
		Tester:    grant.Tester{Name: "Test Tester", PublicKey: l.keys[keyID].Public().(ed25519.PublicKey)},
		Targets:   []grant.Target{{Selector: grant.Selector{Type: grant.Domain, Domain: Target}}},
		NotBefore: Time, NotAfter: Time.Add(24 * time.Hour), Contact: "soc@example.test",
		Activities: []grant.Activity{grant.Recon}}, Time)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign(keyID, l.keys[keyID], sig.PurposeGrant, Digest(t, g))
	if err != nil {
		t.Fatal(err)
	}
	return g, func(w store.Writer) error {
		_, err := w.IssueGrant(g, []sig.Envelope{signature}, sig.WebAuthnPolicy{})
		return err
	}
}

func (l *Log) RevokeGrant(t testing.TB, g grant.Grant, keyID string, at time.Time) func(store.Writer) error {
	t.Helper()
	digest := Digest(t, g)
	intent, err := tlog.RevocationDigest(OrgID, digest, at)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign(keyID, l.keys[keyID], sig.PurposeRevocation, intent)
	if err != nil {
		t.Fatal(err)
	}
	return func(w store.Writer) error {
		_, err := w.RevokeGrant(tlog.Entry{Type: tlog.GrantRevoke, OrgID: OrgID, GrantDigest: digest,
			RevokedAt: at, RevocationSignature: &signature}, sig.WebAuthnPolicy{})
		return err
	}
}

func Digest(t testing.TB, g grant.Grant) canon.Digest {
	t.Helper()
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}
