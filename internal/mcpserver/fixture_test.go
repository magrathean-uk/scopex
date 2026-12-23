package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// logFixture is a live log with the usual test grant, so the MCP client can be
// tested against a real signed revocation status.
// The optional edits change the grant before it is signed.
type logFixture struct {
	db     store.Store
	log    *logsign.Signer
	wire   []byte
	bundle bundle.Bundle
	signer ed25519.PrivateKey
	digest canon.Digest
}

func makeLogFixture(t *testing.T, edits ...func(*grant.Grant)) logFixture {
	t.Helper()
	ctx := context.Background()
	at := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	db, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "log.sqlite"), store.Create)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	identity := []byte("synthetic identity evidence")
	org := tlog.Entry{Type: tlog.OrgRegister, OrgID: "example-org", Domains: []string{"example.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(identity)}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	tester := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	key := tlog.Entry{Type: tlog.KeyAdd, OrgID: org.OrgID, KeyID: "signer-1", PublicKey: signer[32:],
		Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, RoleTitle: "Security", AddedAt: at.Add(-time.Hour)}
	g := grant.Grant{
		V: grant.Version, LogOrigin: testOrigin, GrantID: "AAAAAAAAAAAAAAAAAAAAAAAAAA", OrgID: org.OrgID, OrgDomains: org.Domains,
		Tester: grant.Tester{Name: "Fixture Tester", PublicKey: tester[32:]},
		Targets: []grant.Target{
			{Selector: grant.Selector{Type: grant.Domain, Domain: "*.example.test"}, Basis: grant.OrgDomain},
			{Selector: grant.Selector{Type: grant.CIDR, CIDR: "192.0.2.0/24"}, Basis: grant.Asserted},
		},
		Exclusions: []grant.Exclusion{{Type: grant.Domain, Domain: "excluded.example.test"}},
		NotBefore:  at.Add(-time.Minute), NotAfter: at.Add(7 * 24 * time.Hour),
		Activities: []grant.Activity{grant.Recon}, Constraints: grant.Constraints{Flags: []grant.ConstraintFlag{grant.NoDoS}},
		Contact: "soc@example.test", Notes: "<fixture> — free text", Salt: bytes.Repeat([]byte{0x44}, 32),
		IssuedAt: at.Add(-30 * time.Minute),
	}
	for _, edit := range edits {
		edit(&g)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign(key.KeyID, signer, sig.PurposeGrant, digest)
	if err != nil {
		t.Fatal(err)
	}
	logKey, _, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	log, err := logsign.New(testOrigin, logKey)
	if err != nil {
		t.Fatal(err)
	}
	f := logFixture{db: db, log: log, signer: signer, digest: digest}
	f.append(t, at, func(w store.Writer) error {
		if _, err := w.RegisterOrg(org, identity); err != nil {
			return err
		}
		if _, err := w.AddKey(key); err != nil {
			return err
		}
		_, err := w.IssueGrant(g, []sig.Envelope{signature}, sig.WebAuthnPolicy{})
		return err
	})
	if f.bundle, err = evidence.Build(ctx, db, g.GrantID); err != nil {
		t.Fatal(err)
	}
	if f.wire, err = f.bundle.Canonical(); err != nil {
		t.Fatal(err)
	}
	return f
}

// append changes the log and signs a checkpoint that covers the change.
func (f logFixture) append(t *testing.T, at time.Time, change func(store.Writer) error) {
	t.Helper()
	if err := f.db.Update(t.Context(), func(w store.Writer) error {
		_, err := f.log.Append(w, at, change)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// revoke appends a signed grant.revoke leaf to the live log.
func (f logFixture) revoke(t *testing.T, at time.Time) {
	t.Helper()
	revokeDigest, err := tlog.RevocationDigest(f.bundle.Grant.OrgID, f.digest, at)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.Sign("signer-1", f.signer, sig.PurposeRevocation, revokeDigest)
	if err != nil {
		t.Fatal(err)
	}
	f.append(t, at, func(w store.Writer) error {
		_, err := w.RevokeGrant(tlog.Entry{Type: tlog.GrantRevoke, OrgID: f.bundle.Grant.OrgID, GrantDigest: f.digest,
			RevokedAt: at, RevocationSignature: &signature}, sig.WebAuthnPolicy{})
		return err
	})
}
