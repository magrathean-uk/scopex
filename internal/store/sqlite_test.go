package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func sampleOrg(id string) tlog.Entry {
	return tlog.Entry{Type: tlog.OrgRegister, OrgID: id, Domains: []string{"example.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum([]byte("evidence"))}
}

func TestSQLiteTransactionAndPersistence(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scope #1.sqlite")
	db, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	logKey, logPub, err := tlog.GenerateKey("test.log")
	if err != nil {
		t.Fatal(err)
	}
	org := sampleOrg("test")
	key := tlog.Entry{Type: tlog.KeyAdd, OrgID: org.OrgID, KeyID: "key", PublicKey: public,
		Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: at}
	g, err := grant.New(grant.Grant{OrgID: org.OrgID, OrgDomains: org.Domains,
		Tester:    grant.Tester{Name: "Private Tester", PublicKey: public},
		Targets:   []grant.Target{{Selector: grant.Selector{Type: grant.Domain, Domain: "private.example.test"}}},
		NotBefore: at, NotAfter: at.Add(time.Hour), Contact: "soc@example.test",
		Notes: "Private text", Activities: []grant.Activity{grant.Recon},
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := sig.Sign(key.KeyID, private, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(w Writer) error {
		if _, err := w.RegisterOrg(org, []byte("evidence")); err != nil {
			return err
		}
		if _, err := w.AddKey(key); err != nil {
			return err
		}
		_, err := w.IssueGrant(g, []sig.Envelope{envelope}, sig.WebAuthnPolicy{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(w Writer) error {
		// The duplicate projection fails after the attempted leaf insert.
		_, _ = w.RegisterOrg(org, []byte("evidence"))
		return nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected failed write to abort the transaction, got %v", err)
	}

	revocationTime := at.Add(time.Minute)
	revocationDigest, err := tlog.RevocationDigest(org.OrgID, digest, revocationTime)
	if err != nil {
		t.Fatal(err)
	}
	revokeSignature, err := sig.Sign(key.KeyID, private, revocationDigest)
	if err != nil {
		t.Fatal(err)
	}
	revocation := tlog.Entry{Type: tlog.GrantRevoke, OrgID: org.OrgID, GrantDigest: digest, RevokedAt: revocationTime,
		RevocationSignature: &revokeSignature}
	if err := db.Update(ctx, func(w Writer) error {
		if _, err := w.RevokeGrant(revocation, sig.WebAuthnPolicy{}); err != nil {
			return err
		}
		_, signed, err := tlog.NewCheckpoint(w, "test.log", logKey, revocationTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{TimestampProof: []byte("example")})
	}); err != nil {
		t.Fatal(err)
	}
	second, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.View(ctx, func(r Reader) error {
		count, err := r.LeafCount()
		if err != nil || count != 4 {
			return fmt.Errorf("unexpected leaf count %d (%v)", count, err)
		}
		saved, err := r.GrantByDigest(org.OrgID, digest)
		if err != nil || saved.Grant.GrantID != g.GrantID || saved.Revocation == nil {
			return fmt.Errorf("grant projection or revocation missing: %v", err)
		}
		cp, err := r.Checkpoint(4)
		if err != nil || string(cp.Extras.TimestampProof) != "example" {
			return fmt.Errorf("checkpoint or extra evidence missing: %v", err)
		}
		head, err := tlog.VerifyCheckpoint(cp.Signed, "test.log", logPub)
		if err != nil {
			return err
		}
		proof, err := tlog.ProveInclusion(r, head.Size, saved.Index)
		if err != nil {
			return err
		}
		return tlog.VerifyInclusion(head, saved.Entry, proof)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteConcurrentAppend(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "concurrent.sqlite")
	first, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	const additions = 16
	errs := make(chan error, additions)
	var wg sync.WaitGroup
	for i := range additions {
		db := first
		if i%2 == 1 {
			db = second
		}
		wg.Go(func() {
			errs <- db.Update(ctx, func(w Writer) error {
				_, err := w.RegisterOrg(sampleOrg(fmt.Sprintf("org-%d", i)), nil)
				return err
			})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := first.View(ctx, func(r Reader) error {
		n, err := r.LeafCount()
		if err != nil || n != additions {
			return fmt.Errorf("append count %d, want %d (%v)", n, additions, err)
		}
		_, err = tlog.Root(r, n)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
