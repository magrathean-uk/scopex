package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// checkpointTestTree supplies deterministic roots for signed traversal fixtures.
type checkpointTestTree int64

func (n checkpointTestTree) LeafCount() (int64, error)  { return int64(n), nil }
func (n checkpointTestTree) Leaf(int64) ([]byte, error) { return nil, nil }
func (n checkpointTestTree) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	return make([]tlog.Hash, len(indices)), nil
}

// checkpointTraversalFixture contains 258 signed notes, a serial gap, and two
// distinct notes for one size. It isolates traversal from the rest of an audit.
func checkpointTraversalFixture(tb testing.TB) *SQLite {
	tb.Helper()
	ctx := context.Background()
	db, err := OpenSQLite(ctx, filepath.Join(tb.TempDir(), "checkpoints.sqlite"), Create)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	key, _, err := tlog.GenerateKey(fixtureOrigin)
	if err != nil {
		tb.Fatal(err)
	}
	tx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		tb.Fatal(err)
	}
	defer tx.Rollback()
	for i := int64(0); i < 258; i++ {
		size := i
		if i == 257 {
			size = 256
		}
		_, signed, err := tlog.NewCheckpoint(checkpointTestTree(size), fixtureOrigin, key, fixtureTime.Add(time.Duration(i)*time.Second))
		if err != nil {
			tb.Fatal(err)
		}
		serial := i + 1
		if i >= 100 {
			serial++
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO checkpoints(serial, size, signed, extras) VALUES (?, ?, ?, ?)", serial, size, signed, []byte(`{"timestamp_proof":"ZXhhbXBsZQ=="}`)); err != nil {
			tb.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
	return db
}

// nextCheckpointTwoQueries retains the previous implementation for comparison.
func nextCheckpointTwoQueries(t *transaction, serial int64) (Checkpoint, int64, error) {
	var next int64
	if err := t.row("SELECT serial FROM checkpoints WHERE serial > ? ORDER BY serial LIMIT 1", serial).Scan(&next); err != nil {
		return Checkpoint{}, 0, storageError(err)
	}
	cp, err := loadCheckpoint(t.row("SELECT size, signed, extras FROM checkpoints WHERE serial = ?", next), nil)
	return cp, next, err
}

func TestNextCheckpointTraversal(t *testing.T) {
	db := checkpointTraversalFixture(t)
	serial := int64(math.MinInt64)
	count := 0
	// Match the audit's transaction boundaries, including the last partial batch.
	for {
		err := db.View(t.Context(), func(r Reader) error {
			tx := r.(*transaction)
			for range 256 {
				cp, next, err := tx.NextCheckpoint(serial)
				old, oldNext, oldErr := nextCheckpointTwoQueries(tx, serial)
				if next != oldNext || !reflect.DeepEqual(cp, old) || fmt.Sprint(err) != fmt.Sprint(oldErr) {
					t.Fatalf("after serial %d: one query = (%+v, %d, %v), two queries = (%+v, %d, %v)", serial, cp, next, err, old, oldNext, oldErr)
				}
				if err != nil {
					return err
				}
				want := int64(count + 1)
				if count >= 100 {
					want++
				}
				wantSize := int64(count)
				if count == 257 {
					wantSize = 256
				}
				if next != want || cp.Head.Size != wantSize || string(cp.Extras.TimestampProof) != "example" {
					t.Fatalf("checkpoint %d: serial %d, head %+v, extras %+v", count, next, cp.Head, cp.Extras)
				}
				count++
				serial = next
			}
			return nil
		})
		if errors.Is(err, ErrNotFound) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if count != 258 {
		t.Fatalf("read %d checkpoints, want 258", count)
	}

	for _, tc := range []struct{ name, update string }{
		{"signed note", "UPDATE checkpoints SET signed = x'00' WHERE serial = 1"},
		{"size", "UPDATE checkpoints SET size = size + 1 WHERE serial = 1"},
		{"extras", "UPDATE checkpoints SET extras = x'00' WHERE serial = 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(t.Context(), tc.update); err != nil {
				t.Fatal(err)
			}
			reader := &transaction{ctx: t.Context(), tx: tx}
			cp, next, err := reader.NextCheckpoint(0)
			old, oldNext, oldErr := nextCheckpointTwoQueries(reader, 0)
			if !errors.Is(err, ErrInconsistent) || next != 1 || next != oldNext || !reflect.DeepEqual(cp, old) || fmt.Sprint(err) != fmt.Sprint(oldErr) {
				t.Fatalf("one query = (%+v, %d, %v), two queries = (%+v, %d, %v)", cp, next, err, old, oldNext, oldErr)
			}
		})
	}
}

func TestNextCheckpointAllocations(t *testing.T) {
	db := checkpointTraversalFixture(t)
	err := db.View(t.Context(), func(r Reader) error {
		tx := r.(*transaction)
		allocations := func(next func(*transaction, int64) (Checkpoint, int64, error)) float64 {
			return testing.AllocsPerRun(50, func() {
				if _, _, err := next(tx, 0); err != nil {
					t.Fatal(err)
				}
			})
		}
		single := allocations((*transaction).NextCheckpoint)
		separate := allocations(nextCheckpointTwoQueries)
		if single >= separate {
			t.Errorf("reading a checkpoint used %.0f allocations; the two-query version used %.0f", single, separate)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func BenchmarkCheckpointTraversal(b *testing.B) {
	db := checkpointTraversalFixture(b)
	for _, tc := range []struct {
		name string
		next func(*transaction, int64) (Checkpoint, int64, error)
	}{
		{"two-queries", nextCheckpointTwoQueries}, {"one-query", (*transaction).NextCheckpoint},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for range b.N {
				serial := int64(math.MinInt64)
				for {
					err := db.View(context.Background(), func(r Reader) error {
						for range 256 {
							_, next, err := tc.next(r.(*transaction), serial)
							if err != nil {
								return err
							}
							serial = next
						}
						return nil
					})
					if errors.Is(err, ErrNotFound) {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

const (
	fixtureOrigin = "test.log"
	fixtureLeaves = 8
)

var (
	fixtureTime = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	noPolicy    = sig.WebAuthnPolicy{}
)

// logFixture is a log with one organisation, a current key, a key that was added
// a minute later and a revoked key, a grant in force and a revoked grant, all
// covered by a checkpoint.
type logFixture struct {
	path              string
	db                *SQLite
	logKey, logPublic string
	keys              map[string]ed25519.PrivateKey
	active, revoked   grant.Grant
}

func newLogFixture(t *testing.T) *logFixture {
	t.Helper()
	f := &logFixture{path: filepath.Join(t.TempDir(), "scope #1.sqlite"), keys: make(map[string]ed25519.PrivateKey)}
	f.db = openTest(t, f.path, Create)
	var err error
	if f.logKey, f.logPublic, err = tlog.GenerateKey(fixtureOrigin); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"key", "late", "retired"} {
		if _, f.keys[id], err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	f.active, f.revoked = f.grant(t, nil), f.grant(t, nil)
	keyEntry := func(id string, at time.Time) tlog.Entry {
		return tlog.Entry{Type: tlog.KeyAdd, OrgID: "test", KeyID: id, PublicKey: f.keys[id].Public().(ed25519.PublicKey),
			Alg: sig.Ed25519, Assurance: tlog.IDPAdmin, AddedAt: at}
	}
	retired := keyEntry("retired", fixtureTime)
	retired.Type, retired.RevokedAt = tlog.KeyRevoke, fixtureTime
	err = f.db.Update(t.Context(), func(w Writer) error {
		_, registered := w.RegisterOrg(sampleOrg("test", "example.test"), []byte("evidence"))
		_, added := w.AddKey(keyEntry("key", fixtureTime))
		_, addedLate := w.AddKey(keyEntry("late", fixtureTime.Add(time.Minute)))
		_, addedRetired := w.AddKey(keyEntry("retired", fixtureTime))
		_, keyRevoked := w.RevokeKey(retired)
		_, issued := w.IssueGrant(f.active, f.sign(t, f.active, "key"), noPolicy)
		_, issuedRevoked := w.IssueGrant(f.revoked, f.sign(t, f.revoked, "key"), noPolicy)
		_, grantRevoked := w.RevokeGrant(f.revocation(t, f.revoked, "key", fixtureTime), noPolicy)
		if err := errors.Join(registered, added, addedLate, addedRetired, keyRevoked, issued, issuedRevoked, grantRevoked); err != nil {
			return err
		}
		_, signed, err := tlog.NewCheckpoint(w, fixtureOrigin, f.logKey, fixtureTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{})
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *logFixture) grant(t *testing.T, change func(*grant.Grant)) grant.Grant {
	t.Helper()
	draft := grant.Grant{LogOrigin: fixtureOrigin, OrgID: "test", OrgDomains: []string{"example.test"},
		Tester:    grant.Tester{Name: "Private Tester", PublicKey: f.keys["key"].Public().(ed25519.PublicKey)},
		Targets:   []grant.Target{{Selector: grant.Selector{Type: grant.Domain, Domain: "private.example.test"}}},
		NotBefore: fixtureTime, NotAfter: fixtureTime.Add(time.Hour), Contact: "soc@example.test",
		Notes: "Private text", Activities: []grant.Activity{grant.Recon}}
	if change != nil {
		change(&draft)
	}
	g, err := grant.New(draft, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (f *logFixture) digest(t *testing.T, g grant.Grant) canon.Digest {
	t.Helper()
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func (f *logFixture) envelope(t *testing.T, keyID string, purpose sig.Purpose, digest canon.Digest) sig.Envelope {
	t.Helper()
	envelope, err := sig.Sign(keyID, f.keys[keyID], purpose, digest)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func (f *logFixture) sign(t *testing.T, g grant.Grant, keyID string) []sig.Envelope {
	t.Helper()
	return []sig.Envelope{f.envelope(t, keyID, sig.PurposeGrant, f.digest(t, g))}
}

// bare signs a digest the way version 1 did. sig.Sign refuses to.
func (f *logFixture) bare(digest canon.Digest) sig.Envelope {
	return sig.Envelope{KeyID: "key", Alg: sig.Ed25519, Signature: ed25519.Sign(f.keys["key"], digest[:])}
}

func (f *logFixture) revocation(t *testing.T, g grant.Grant, keyID string, at time.Time) tlog.Entry {
	t.Helper()
	digest, err := tlog.RevocationDigest(g.OrgID, f.digest(t, g), at)
	if err != nil {
		t.Fatal(err)
	}
	envelope := f.envelope(t, keyID, sig.PurposeRevocation, digest)
	return tlog.Entry{Type: tlog.GrantRevoke, OrgID: g.OrgID, GrantDigest: f.digest(t, g), RevokedAt: at,
		RevocationSignature: &envelope}
}

// otherTree and shorterTree present another log than the stored one.
type otherTree struct{ Reader }

func (r otherTree) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	hashes, err := r.Reader.ReadHashes(indices)
	for i := range hashes {
		hashes[i][0] ^= 1
	}
	return hashes, err
}

type shorterTree struct{ Reader }

func (r shorterTree) LeafCount() (int64, error) {
	size, err := r.Reader.LeafCount()
	return size - 1, err
}

// What the store accepts is in an append-only log for ever, so every refusal has
// to leave the log and its checkpoint as they were.
func TestIneligibleWritesAreRefused(t *testing.T) {
	f := newLogFixture(t)
	candidate := f.grant(t, nil)
	issue := func(g grant.Grant, signatures ...sig.Envelope) func(Writer) error {
		return func(w Writer) error { _, err := w.IssueGrant(g, signatures, noPolicy); return err }
	}
	revoke := func(e tlog.Entry) func(Writer) error {
		return func(w Writer) error { _, err := w.RevokeGrant(e, noPolicy); return err }
	}
	save := func(origin, key string, at time.Time, tree func(Writer) tlog.Reader) func(Writer) error {
		return func(w Writer) error {
			_, signed, err := tlog.NewCheckpoint(tree(w), origin, key, at)
			if err != nil {
				t.Fatal(err)
			}
			return w.SaveCheckpoint(signed, tlog.Extras{})
		}
	}
	stored := func(w Writer) tlog.Reader { return w }
	later := fixtureTime.Add(time.Minute)

	forged := f.sign(t, candidate, "key")[0]
	forged.Signature = slices.Clone(forged.Signature)
	forged.Signature[0] ^= 1
	unknown := f.sign(t, candidate, "key")[0]
	unknown.KeyID = "unknown"
	wrongPurpose := f.envelope(t, "key", sig.PurposeRevocation, f.digest(t, candidate))
	foreignDomain := f.grant(t, func(g *grant.Grant) { g.OrgDomains = []string{"other.test"} })
	foreignLog := f.grant(t, func(g *grant.Grant) { g.LogOrigin = "other.log" })
	legacy := candidate
	legacy.V, legacy.LogOrigin = grant.LegacyVersion, ""

	forgedRevocation := f.revocation(t, f.active, "key", later)
	forgedRevocation.RevokedAt = later.Add(time.Second)
	bareRevocation := f.revocation(t, f.active, "key", later)
	bareDigest, err := tlog.RevocationDigest("test", f.digest(t, f.active), later)
	if err != nil {
		t.Fatal(err)
	}
	bareEnvelope := f.bare(bareDigest)
	bareRevocation.RevocationSignature = &bareEnvelope

	otherKey, _, err := tlog.GenerateKey("other.log")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		do   func(Writer) error
	}{
		{"domain of another organisation", func(w Writer) error {
			_, err := w.RegisterOrg(sampleOrg("second", "example.test"), nil)
			return err
		}},
		{"grant with a forged signature", issue(candidate, forged)},
		{"grant without a signature", issue(candidate)},
		{"grant signed for another purpose", issue(candidate, wrongPurpose)},
		{"grant signed by an unknown key", issue(candidate, unknown)},
		{"grant signed by a revoked key", issue(candidate, f.sign(t, candidate, "retired")...)},
		{"grant issued before its key was added", issue(candidate, f.sign(t, candidate, "late")...)},
		{"grant with an unregistered domain", issue(foreignDomain, f.sign(t, foreignDomain, "key")...)},
		{"grant for another log", issue(foreignLog, f.sign(t, foreignLog, "key")...)},
		{"grant of version 1", issue(legacy, f.bare(f.digest(t, legacy)))},
		{"grant issued twice", issue(f.active, f.sign(t, f.active, "key")...)},
		{"revocation with a forged signature", revoke(forgedRevocation)},
		{"revocation signed as a bare digest", revoke(bareRevocation)},
		{"revocation signed by a revoked key", revoke(f.revocation(t, f.active, "retired", later))},
		{"revocation before its key was added", revoke(f.revocation(t, f.active, "late", fixtureTime))},
		{"revocation before the grant was issued", revoke(f.revocation(t, f.active, "key", fixtureTime.Add(-time.Second)))},
		{"revocation a second time", revoke(f.revocation(t, f.revoked, "key", later))},
		{"revocation of an unknown grant", revoke(f.revocation(t, candidate, "key", later))},
		{"checkpoint of another tree", save(fixtureOrigin, f.logKey, later, func(w Writer) tlog.Reader { return otherTree{w} })},
		{"checkpoint of a smaller tree", save(fixtureOrigin, f.logKey, later, func(w Writer) tlog.Reader { return shorterTree{w} })},
		{"checkpoint from an earlier time", save(fixtureOrigin, f.logKey, fixtureTime.Add(-time.Second), stored)},
		{"checkpoint of another origin", save("other.log", otherKey, later, stored)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.state(t)
			if err := f.db.Update(t.Context(), tc.do); err == nil {
				t.Error("the write was accepted")
			}
			if after := f.state(t); after != before {
				t.Errorf("the refused write changed the log from %+v to %+v", before, after)
			}
		})
	}

	// The same inputs without the fault are accepted.
	for name, do := range map[string]func(Writer) error{
		"grant":      issue(candidate, f.sign(t, candidate, "key")...),
		"revocation": revoke(f.revocation(t, f.active, "key", later)),
		"checkpoint": save(fixtureOrigin, f.logKey, later, stored),
	} {
		if err := f.db.Update(t.Context(), do); err != nil {
			t.Errorf("a proper %s was refused: %v", name, err)
		}
	}
}

type logState struct {
	leaves     int64
	checkpoint string
}

func (f *logFixture) state(t *testing.T) (s logState) {
	t.Helper()
	if err := f.db.View(t.Context(), func(r Reader) error {
		var err error
		if s.leaves, err = r.LeafCount(); err != nil {
			return err
		}
		cp, err := r.LatestCheckpoint()
		s.checkpoint = string(cp.Signed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// tamper changes rows past the methods that keep them and the leaves in step.
func (f *logFixture) tamper(t *testing.T, query string, args ...any) {
	t.Helper()
	if err := f.db.run(t.Context(), false, func(tx *transaction) error { return tx.exec(query, args...) }); err != nil {
		t.Fatal(err)
	}
}

func TestRowsMustPointToTheirLeaves(t *testing.T) {
	// Leaf 4 revokes a key and leaf 7 revokes the other grant.
	for _, tc := range []struct{ name, change string }{
		{"revocation of another grant", "UPDATE grants SET revoke_idx = 7 WHERE revoke_idx IS NULL"},
		{"key revocation for a grant", "UPDATE grants SET revoke_idx = 4 WHERE revoke_idx IS NULL"},
		{"issue leaf of another grant", "UPDATE grants SET issue_idx = 6 WHERE revoke_idx IS NULL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogFixture(t)
			f.tamper(t, "DELETE FROM grants WHERE id = ?", f.revoked.GrantID)
			f.tamper(t, tc.change)
			err := f.db.View(t.Context(), func(r Reader) error {
				_, _, err := r.GrantStatus("test", f.digest(t, f.active))
				return err
			})
			if !errors.Is(err, ErrInconsistent) {
				t.Fatalf("got %v, want ErrInconsistent", err)
			}
		})
	}
	f := newLogFixture(t)
	f.tamper(t, "UPDATE signer_keys SET revoke_idx = 7 WHERE key_id = 'key'")
	if err := f.db.View(t.Context(), func(r Reader) error { _, err := r.Key("test", "key"); return err }); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("got %v, want ErrInconsistent", err)
	}
}

// A leaf that was changed together with its own hash still belongs to its row, but
// not to the signed tree. No write may rely on it.
func TestWritesNeedLeavesOfTheSignedTree(t *testing.T) {
	var f *logFixture
	var candidate grant.Grant
	later := fixtureTime.Add(time.Minute)
	issue := func(w Writer) error {
		_, err := w.IssueGrant(candidate, f.sign(t, candidate, "key"), noPolicy)
		return err
	}
	revokeGrant := func(w Writer) error {
		_, err := w.RevokeGrant(f.revocation(t, f.active, "key", later), noPolicy)
		return err
	}
	revokeKey := func(w Writer) error {
		key, err := w.Key("test", "key")
		if err != nil {
			return err
		}
		entry := key.Entry
		entry.Type, entry.RevokedAt = tlog.KeyRevoke, later
		_, err = w.RevokeKey(entry)
		return err
	}
	for _, tc := range []struct {
		name   string
		leaf   int64
		change func(*tlog.Entry)
		writes []func(Writer) error
	}{
		{"organisation", 0, func(e *tlog.Entry) { e.EvidenceDigest[0] ^= 1 }, []func(Writer) error{issue}},
		{"key", 1, func(e *tlog.Entry) { e.Assurance = tlog.IDPMember }, []func(Writer) error{issue, revokeGrant, revokeKey}},
		{"grant", 5, func(e *tlog.Entry) { e.SignerKeyIDs = []string{"late"} }, []func(Writer) error{revokeGrant}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f = newLogFixture(t)
			candidate = f.grant(t, nil)
			for i, write := range tc.writes {
				err := f.db.Update(t.Context(), func(w Writer) error {
					if err := write(w); err != nil {
						return err
					}
					return errUndo
				})
				if err != errUndo {
					t.Fatalf("write %d was refused before the change: %v", i, err)
				}
			}
			var leaf []byte
			if err := f.db.View(t.Context(), func(r Reader) error {
				raw, err := r.Leaf(tc.leaf)
				if err != nil {
					return err
				}
				entry, err := tlog.DecodeEntry(raw)
				if err != nil {
					return err
				}
				tc.change(&entry)
				leaf, err = entry.Canonical()
				return err
			}); err != nil {
				t.Fatal(err)
			}
			hash := merkle.RecordHash(leaf)
			f.tamper(t, "UPDATE leaves SET body = ? WHERE idx = ?", leaf, tc.leaf)
			f.tamper(t, "UPDATE hashes SET hash = ? WHERE idx = ?", hash[:], merkle.StoredHashIndex(0, tc.leaf))
			for i, write := range tc.writes {
				if err := f.db.Update(t.Context(), write); !errors.Is(err, ErrInconsistent) {
					t.Errorf("write %d gave %v, want ErrInconsistent", i, err)
				}
			}
		})
	}
}

var errUndo = errors.New("undo")

// The status of a grant is asked for anonymously, so its cost must not depend on
// the private body, and a damaged body must not hide a revocation.
func TestGrantStatusDoesNotReadTheBody(t *testing.T) {
	f := newLogFixture(t)
	f.tamper(t, "UPDATE grants SET body = X'7B7D'")
	if err := f.db.View(t.Context(), func(r Reader) error {
		issue, revocation, err := r.GrantStatus("test", f.digest(t, f.revoked))
		if err != nil || issue.Index != 6 || revocation == nil || revocation.Index != 7 {
			t.Errorf("revoked grant: issue %d, revocation %v, error %v", issue.Index, revocation, err)
		}
		if _, revocation, err := r.GrantStatus("test", f.digest(t, f.active)); err != nil || revocation != nil {
			t.Errorf("active grant: revocation %v, error %v", revocation, err)
		}
		if _, _, err := r.GrantStatus("other", f.digest(t, f.active)); !errors.Is(err, ErrNotFound) {
			t.Errorf("grant of another organisation: %v", err)
		}
		if _, err := r.GrantByDigest("test", f.digest(t, f.active)); !errors.Is(err, ErrInconsistent) {
			t.Errorf("a body that is not the logged grant was returned: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOrgLeaves(t *testing.T) {
	f := newLogFixture(t)
	digest := f.digest(t, f.active)
	if err := f.db.Update(t.Context(), func(w Writer) error {
		if _, err := w.RegisterOrg(sampleOrg("second", "second.test"), nil); err != nil {
			return err
		}
		_, err := w.RevokeGrant(f.revocation(t, f.active, "key", fixtureTime), noPolicy)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		org      string
		from, to int64
		limit    int
		want     []int64
	}{
		{"test", 0, 10, 100, []int64{0, 1, 2, 3, 4, 5, 6, 7, 9}},
		{"second", 0, 10, 100, []int64{8}},
		{"test", 0, 10, 3, []int64{0, 1, 2}},
		{"test", 4, 10, 4, []int64{4, 5, 6, 7}},
		{"test", 7, 9, 100, []int64{7}},
		{"test", 0, 10, 0, nil},
		{"unknown", 0, 10, 100, nil},
	} {
		if err := f.db.View(t.Context(), func(r Reader) error {
			got, err := r.OrgLeaves(tc.org, tc.from, tc.to, tc.limit)
			if err == nil && !slices.Equal(got, tc.want) {
				t.Errorf("%+v: got %v", tc, got)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.View(t.Context(), func(r Reader) error {
		all, err := r.Registrations()
		if err != nil {
			return err
		}
		if len(all) != 2 || all[0].Index != 0 || all[0].Entry.OrgID != "test" || all[1].Index != 8 || all[1].Entry.OrgID != "second" {
			t.Errorf("unexpected registrations: %+v", all)
		}
		_, revocation, err := r.GrantStatus("test", digest)
		if err == nil && (revocation == nil || revocation.Index != 9) {
			t.Errorf("unexpected revocation: %+v", revocation)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReadHashes(t *testing.T) {
	f := newLogFixture(t)
	if err := f.db.View(t.Context(), func(r Reader) error {
		for _, indices := range [][]int64{nil, {0}, {0, 1, 5, 7, 8, 14}, {5, 7, 1, 1, 0, 14}} {
			got, err := r.ReadHashes(indices)
			if err != nil || got == nil || len(got) != len(indices) {
				t.Fatalf("hashes for %v: got %d and %v", indices, len(got), err)
			}
			for i, index := range indices {
				one, err := r.ReadHashes([]int64{index})
				if err != nil || got[i] != one[0] {
					t.Fatalf("hash %d at position %d differs: %v", index, i, err)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.tamper(t, "DELETE FROM hashes WHERE idx = 5")
	if err := f.db.View(t.Context(), func(r Reader) error {
		for _, indices := range [][]int64{{5, 6, 7, 8}, {1, 2, 5, 7}, {1, 2, 3, 5}} {
			if got, err := r.ReadHashes(indices); !errors.Is(err, ErrNotFound) || got != nil {
				t.Fatalf("hashes for %v: got %d and %v, want no hashes and ErrNotFound", indices, len(got), err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Reading a proof should cost substantially less than fetching its hashes one at a time.
func TestReadHashesAllocations(t *testing.T) {
	f := newLogFixture(t)
	if err := f.db.View(t.Context(), func(r Reader) error {
		allocs := func(indices []int64) float64 {
			return testing.AllocsPerRun(20, func() {
				if _, err := r.ReadHashes(indices); err != nil {
					t.Fatal(err)
				}
			})
		}
		indices := []int64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
		batch, separate := allocs(indices), float64(len(indices))*allocs(indices[:1])
		if batch >= separate/2 {
			t.Errorf("%.0f allocations for a batch, want less than half of %.0f", batch, separate)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
