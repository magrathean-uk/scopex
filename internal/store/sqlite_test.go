package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func sampleOrg(id, domain string) tlog.Entry {
	return tlog.Entry{Type: tlog.OrgRegister, OrgID: id, Domains: []string{domain},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum([]byte("evidence"))}
}

func openTest(t *testing.T, path string, mode Mode) *SQLite {
	t.Helper()
	db, err := OpenSQLite(t.Context(), path, mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSQLiteTransactionAndPersistence(t *testing.T) {
	ctx := context.Background()
	f := newLogFixture(t)
	if err := f.db.Update(ctx, func(w Writer) error {
		// The duplicate projection fails after the attempted leaf insert.
		_, _ = w.RegisterOrg(sampleOrg("test", "second.test"), []byte("evidence"))
		return nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected failed write to abort the transaction, got %v", err)
	}
	digest := f.digest(t, f.active)
	revocationTime := fixtureTime.Add(time.Minute)
	if err := f.db.Update(ctx, func(w Writer) error {
		if _, err := w.RevokeGrant(f.revocation(t, f.active, "key", revocationTime), noPolicy); err != nil {
			return err
		}
		_, signed, err := tlog.NewCheckpoint(w, fixtureOrigin, f.logKey, revocationTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{TimestampProof: []byte("example")})
	}); err != nil {
		t.Fatal(err)
	}
	size := int64(fixtureLeaves + 1)
	second := openTest(t, f.path, Existing)
	if err := second.View(ctx, func(r Reader) error {
		count, err := r.LeafCount()
		if err != nil || count != size {
			return fmt.Errorf("unexpected leaf count %d (%v)", count, err)
		}
		saved, err := r.GrantByDigest("test", digest)
		if err != nil || saved.Grant.GrantID != f.active.GrantID || saved.Revocation == nil {
			return fmt.Errorf("grant projection or revocation missing: %v", err)
		}
		cp, err := r.Checkpoint(size)
		if err != nil || string(cp.Extras.TimestampProof) != "example" {
			return fmt.Errorf("checkpoint or extra evidence missing: %v", err)
		}
		head, err := tlog.VerifyCheckpoint(cp.Signed, fixtureOrigin, f.logPublic)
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

// Two organisations claim each domain at the same time, through two connection
// pools. One of them gets it, and the leaf of the other is not in the log.
func TestSQLiteConcurrentAppend(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "concurrent.sqlite")
	first := openTest(t, path, Create)
	second := openTest(t, path, Existing)
	const domains = 8
	results := make([]error, 2*domains)
	var wg sync.WaitGroup
	for i := range results {
		db := first
		if i%2 == 1 {
			db = second
		}
		wg.Go(func() {
			results[i] = db.Update(ctx, func(w Writer) error {
				_, err := w.RegisterOrg(sampleOrg(fmt.Sprintf("org-%d", i), fmt.Sprintf("domain-%d.test", i/2)), nil)
				return err
			})
		})
	}
	wg.Wait()
	for i := range domains {
		a, b := results[2*i], results[2*i+1]
		if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrConflict) {
			t.Errorf("domain %d: want one registration and one conflict, got %v and %v", i, a, b)
		}
	}
	if err := first.View(ctx, func(r Reader) error {
		n, err := r.LeafCount()
		if err != nil || n != domains {
			return fmt.Errorf("append count %d, want %d (%v)", n, domains, err)
		}
		_, err = tlog.Root(r, n)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
