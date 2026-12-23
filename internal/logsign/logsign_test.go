package logsign_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/logsign/logtest"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func update(t *testing.T, l *logtest.Log, sign func(store.Writer) (store.Checkpoint, error)) (cp store.Checkpoint, err error) {
	t.Helper()
	err = l.Store.Update(t.Context(), func(w store.Writer) (err error) {
		cp, err = sign(w)
		return err
	})
	return cp, err
}

func fresh(t *testing.T, l *logtest.Log, at time.Time) (cp store.Checkpoint, err error) {
	t.Helper()
	err = l.Store.View(t.Context(), func(r store.Reader) (err error) {
		cp, err = l.Signer.Fresh(r, at)
		return err
	})
	return cp, err
}

func leaves(t *testing.T, l *logtest.Log) (size int64) {
	t.Helper()
	if err := l.Store.View(t.Context(), func(r store.Reader) (err error) {
		size, err = r.LeafCount()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return size
}

func TestClockThatStepsBack(t *testing.T) {
	for _, tc := range []struct {
		behind  time.Duration
		refused bool
	}{{0, false}, {time.Minute, false}, {5 * time.Minute, false}, {5*time.Minute + time.Second, true}, {24 * time.Hour, true}} {
		t.Run(tc.behind.String(), func(t *testing.T) {
			l := logtest.New(t)
			l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"))
			at := logtest.Time.Add(-tc.behind)
			status, statusErr := fresh(t, l, at)
			cp, err := update(t, l, func(w store.Writer) (store.Checkpoint, error) {
				return l.Signer.Append(w, at, logtest.Register("second", "second.test"))
			})
			if tc.refused {
				if !errors.Is(err, logsign.ErrClockBehind) || !errors.Is(statusErr, logsign.ErrClockBehind) {
					t.Fatalf("append gave %v and status %v, want ErrClockBehind", err, statusErr)
				}
				if n := leaves(t, l); n != 1 {
					t.Fatalf("the refused change left %d leaves", n)
				}
				return
			}
			if err != nil || statusErr != nil {
				t.Fatalf("append gave %v and status %v", err, statusErr)
			}
			if !cp.Head.Time.Equal(logtest.Time) || !status.Head.Time.Equal(logtest.Time) {
				t.Fatalf("the log went back from %s to %s and %s", logtest.Time, cp.Head.Time, status.Head.Time)
			}
		})
	}
}

// The log key and the database are kept apart, so what somebody wrote to the
// database alone must not get a signature.
func TestChangedTreeIsNotSigned(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *logtest.Log)
	}{
		{"leaf added past the signer", func(t *testing.T, l *logtest.Log) {
			if err := l.Store.Update(t.Context(), logtest.Register("intruder", "intruder.test")); err != nil {
				t.Fatal(err)
			}
		}},
		// Position 2 holds the hash over leaves 0 and 1, which is the root.
		{"tree hash changed", func(t *testing.T, l *logtest.Log) {
			l.Exec(t, "UPDATE hashes SET hash = zeroblob(32) WHERE idx = 2")
		}},
		{"tree hash removed", func(t *testing.T, l *logtest.Log) { l.Exec(t, "DELETE FROM hashes WHERE idx = 2") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := logtest.New(t)
			l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), logtest.Register("second", "second.test"))
			tc.change(t, l)
			before := leaves(t, l)
			if _, err := fresh(t, l, logtest.Time); !errors.Is(err, logsign.ErrHeadMismatch) {
				t.Errorf("status gave %v, want ErrHeadMismatch", err)
			}
			if _, err := update(t, l, func(w store.Writer) (store.Checkpoint, error) {
				return l.Signer.Append(w, logtest.Time, logtest.Register("third", "third.test"))
			}); !errors.Is(err, logsign.ErrHeadMismatch) {
				t.Errorf("append gave %v, want ErrHeadMismatch", err)
			}
			if after := leaves(t, l); after != before {
				t.Errorf("the refused change grew the log from %d to %d leaves", before, after)
			}
		})
	}
}

// A grant must be signed by the key that the signed tree holds, not by one that
// somebody wrote over it in the database.
func TestGrantNeedsTheEnrolledKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(leaf, hash []byte) string
	}{
		{"leaf changed", func(leaf, _ []byte) string {
			return fmt.Sprintf("UPDATE leaves SET body = X'%x' WHERE idx = 1", leaf)
		}},
		// Position 1 holds the hash of leaf 1. The root at position 2 stays.
		{"leaf and its hash changed", func(leaf, hash []byte) string {
			return fmt.Sprintf("UPDATE leaves SET body = X'%x' WHERE idx = 1; UPDATE hashes SET hash = X'%x' WHERE idx = 1", leaf, hash)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := logtest.New(t)
			l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"))
			var entry tlog.Entry
			if err := l.Store.View(t.Context(), func(r store.Reader) error {
				key, err := r.Key(logtest.OrgID, "a")
				entry = key.Entry
				return err
			}); err != nil {
				t.Fatal(err)
			}
			l.AddKey(t, "a") // Only makes another private key, which signs the grant.
			g, issue := l.Issue(t, "a")
			entry.PublicKey = g.Tester.PublicKey
			leaf, err := entry.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			hash := merkle.RecordHash(leaf)
			l.Exec(t, tc.change(leaf, hash[:]))
			l.Exec(t, fmt.Sprintf("UPDATE signer_keys SET fingerprint = X'%x'", canon.Sum(entry.PublicKey)))
			if _, err := update(t, l, func(w store.Writer) (store.Checkpoint, error) {
				if _, err := l.Signer.CheckHead(w); err != nil {
					t.Fatalf("the signed root shows the change by itself: %v", err)
				}
				return l.Signer.Append(w, logtest.Time, issue)
			}); !errors.Is(err, store.ErrInconsistent) {
				t.Errorf("got %v, want ErrInconsistent", err)
			}
			if n := leaves(t, l); n != 2 {
				t.Errorf("the refused grant left %d leaves", n)
			}
		})
	}
}

func TestPublish(t *testing.T) {
	l := logtest.New(t)
	publish := func(at time.Time) store.Checkpoint {
		t.Helper()
		cp, err := update(t, l, func(w store.Writer) (store.Checkpoint, error) { return l.Signer.Publish(w, at) })
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	if cp := publish(logtest.Time); cp.Head.Size != 0 {
		t.Fatalf("an empty log got a checkpoint of size %d", cp.Head.Size)
	}
	if err := l.Store.Update(t.Context(), logtest.Register(logtest.OrgID, "example.test")); err != nil {
		t.Fatal(err)
	}
	first := publish(logtest.Time.Add(time.Minute))
	if first.Head.Size != 1 || !first.Head.Time.Equal(logtest.Time.Add(time.Minute)) {
		t.Fatalf("the added leaf was not covered: %+v", first.Head)
	}
	// Evidence collected for a checkpoint has to survive a repeated call.
	if err := l.Store.Update(t.Context(), func(w store.Writer) error {
		return w.SaveCheckpoint(first.Signed, tlog.Extras{TimestampProof: []byte("proof")})
	}); err != nil {
		t.Fatal(err)
	}
	again := publish(logtest.Time.Add(time.Hour))
	if !bytes.Equal(again.Signed, first.Signed) || string(again.Extras.TimestampProof) != "proof" {
		t.Fatalf("an unchanged log got a new checkpoint: %+v", again)
	}
}

func TestSignerMustMatchTheLog(t *testing.T) {
	l := logtest.New(t)
	l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"))
	other := logtest.New(t).Signer
	for name, sign := range map[string]func(store.Writer) (store.Checkpoint, error){
		"check":   func(w store.Writer) (store.Checkpoint, error) { return other.CheckHead(w) },
		"status":  func(w store.Writer) (store.Checkpoint, error) { return other.Fresh(w, logtest.Time) },
		"publish": func(w store.Writer) (store.Checkpoint, error) { return other.Publish(w, logtest.Time) },
		"append": func(w store.Writer) (store.Checkpoint, error) {
			return other.Append(w, logtest.Time, logtest.Register("second", "second.test"))
		},
	} {
		if _, err := update(t, l, sign); !errors.Is(err, logsign.ErrKeyMismatch) {
			t.Errorf("%s with another key: %v", name, err)
		}
	}
	if _, err := logsign.New("other.log", other.SignerKey()); !errors.Is(err, logsign.ErrKeyMismatch) {
		t.Errorf("a key was accepted for another origin: %v", err)
	}
}

func TestHighWater(t *testing.T) {
	l := logtest.New(t)
	hw := logsign.HighWaterFor(l.Path)
	check := func(s store.Store, origin string) error {
		return s.View(t.Context(), func(r store.Reader) error { return hw.Check(r, origin) })
	}
	first := l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"))
	if err := check(l.Store, logtest.Origin); err != nil {
		t.Fatalf("a log without a record was refused: %v", err)
	}
	if err := hw.Record(first.Head); err != nil {
		t.Fatal(err)
	}

	// Take a backup, then publish more.
	if err := l.Store.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	l.Store = open(t, l.Path)
	second := l.Append(t, logtest.Time, logtest.Register("second", "second.test"))
	// This is the state after a crash between the commit and the record.
	if err := check(l.Store, logtest.Origin); err != nil {
		t.Fatalf("a log ahead of its record was refused: %v", err)
	}
	if err := hw.Record(second.Head); err != nil {
		t.Fatal(err)
	}
	if err := hw.Record(first.Head); err != nil {
		t.Fatalf("a late record of an earlier head: %v", err)
	}
	if err := check(l.Store, logtest.Origin); err != nil {
		t.Fatalf("the current log was refused: %v", err)
	}
	if err := check(l.Store, "other.log"); !errors.Is(err, logsign.ErrRolledBack) {
		t.Errorf("record of another origin: %v", err)
	}

	restored := *l
	restored.Path = filepath.Join(t.TempDir(), "restored.sqlite")
	if err := os.WriteFile(restored.Path, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	restored.Store = open(t, restored.Path)
	if err := check(restored.Store, logtest.Origin); !errors.Is(err, logsign.ErrRolledBack) {
		t.Errorf("an older copy: %v", err)
	}
	// A copy that went on is as long as the record and longer, but another log.
	for _, name := range []string{"fork-a", "fork-b"} {
		forked := restored.Append(t, logtest.Time, logtest.Register(name, name+".test"))
		if err := check(restored.Store, logtest.Origin); !errors.Is(err, logsign.ErrRolledBack) {
			t.Errorf("a fork of size %d: %v", forked.Head.Size, err)
		}
	}

	if err := os.WriteFile(hw.Path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(l.Store, logtest.Origin); err == nil {
		t.Error("a damaged record was ignored")
	}
	if err := hw.Record(second.Head); err == nil {
		t.Error("a damaged record was replaced")
	}
}

func open(t *testing.T, path string) *store.SQLite {
	t.Helper()
	db, err := store.OpenSQLite(t.Context(), path, store.Existing)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAudit(t *testing.T) {
	// 0 org, 1 and 2 keys, 3 and 4 grants, 5 key revocation, 6 grant revocation.
	build := func(t *testing.T) *logtest.Log {
		l := logtest.New(t)
		l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"), l.AddKey(t, "b"))
		_, issueKept := l.Issue(t, "a")
		revoked, issueRevoked := l.Issue(t, "b")
		l.Append(t, logtest.Time, issueKept, issueRevoked, l.RevokeKey("b", logtest.Time), l.RevokeGrant(t, revoked, "a", logtest.Time))
		return l
	}
	sound := []string{"unchanged", "identity evidence not kept", "older checkpoints not kept", "database not upgraded yet"}
	for _, tc := range []struct{ name, change string }{
		{"unchanged", ""},
		{"leaf changed", "UPDATE leaves SET body = CAST(replace(CAST(body AS TEXT), 'idp-admin', 'idp-member') AS BLOB) WHERE idx = 1"},
		{"tree hash changed", "UPDATE hashes SET hash = zeroblob(32) WHERE idx = 0"},
		{"grant revocation cleared", "UPDATE grants SET revoke_idx = NULL"},
		{"key revocation cleared", "UPDATE signer_keys SET revoke_idx = NULL"},
		{"grant row removed", "DELETE FROM grants WHERE issue_idx = 3"},
		{"identity evidence changed", "UPDATE organisations SET evidence = X'00'"},
		{"identity evidence not kept", "UPDATE organisations SET evidence = NULL"},
		{"grant text changed", "UPDATE grants SET body = CAST(replace(CAST(body AS TEXT), 'Test Tester', 'Other Tester') AS BLOB) WHERE issue_idx = 3"},
		{"grant ID changed", "UPDATE grants SET id = 'AAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE issue_idx = 3"},
		{"grant signatures removed", "UPDATE grants SET signatures = CAST('[]' AS BLOB) WHERE issue_idx = 3"},
		{"grant signatures of another key", "UPDATE grants SET signatures = (SELECT signatures FROM grants WHERE issue_idx = 4)"},
		{"grant signature forged", `UPDATE grants SET signatures = (SELECT CAST(replace(CAST(signatures AS TEXT), '"key_id":"b"', '"key_id":"a"') AS BLOB)
			FROM grants WHERE issue_idx = 4) WHERE issue_idx = 3`},
		{"key fingerprint changed", "UPDATE signer_keys SET fingerprint = zeroblob(32) WHERE key_id = 'a'"},
		{"domain released", "DELETE FROM organisation_domains"},
		{"domain held without a registration", "INSERT INTO organisation_domains VALUES ('free.test', 'test')"},
		{"key row without a leaf", `INSERT INTO signer_keys (org_id, key_id, fingerprint, add_idx) VALUES ('test', 'c', zeroblob(32), 6)`},
		{"key row behind the last leaf", `INSERT INTO signer_keys (org_id, key_id, fingerprint, add_idx) VALUES ('test', 'c', zeroblob(32), 99)`},
		{"grant row without a leaf", `INSERT INTO grants (id, org_id, digest, issue_idx, body, signatures)
			SELECT 'BBBBBBBBBBBBBBBBBBBBBBBBBB', org_id, zeroblob(32), 0, body, signatures FROM grants WHERE issue_idx = 3`},
		{"revocation of a grant without a leaf", "UPDATE grants SET revoke_idx = 5 WHERE issue_idx = 3"},
		{"tree hash without a leaf", "INSERT INTO hashes SELECT MAX(idx) + 50, zeroblob(32) FROM hashes"},
		{"older checkpoint damaged", "UPDATE checkpoints SET signed = X'00' WHERE size = 3"},
		{"older checkpoint of another tree", `UPDATE checkpoints SET signed = CAST(replace(CAST(signed AS TEXT), char(10) || '3' || char(10), char(10) || '2' || char(10)) AS BLOB),
			size = 2 WHERE size = 3`},
		{"older checkpoint under another size", "UPDATE checkpoints SET size = 2 WHERE size = 3"},
		{"older checkpoints out of order", "UPDATE checkpoints SET serial = 99 WHERE size = 3"},
		{"older checkpoints not kept", "DELETE FROM checkpoints WHERE size < 7"},
		// Schema version 1 has no table of domains.
		{"database not upgraded yet", `DROP TABLE organisation_domains; DROP INDEX grants_by_issue; DROP INDEX grants_by_revocation;
			UPDATE scopex_schema SET version = 1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := build(t)
			if tc.change != "" {
				l.Exec(t, tc.change)
			}
			// The signed root alone shows none of these.
			if err := l.Store.View(t.Context(), func(r store.Reader) error { _, err := l.Signer.CheckHead(r); return err }); err != nil {
				t.Fatal(err)
			}
			var done, total int64
			err := logsign.Audit(t.Context(), l.Store, l.Signer, func(d, n int64) { done, total = d, n })
			if !slices.Contains(sound, tc.name) {
				if !errors.Is(err, logsign.ErrHeadMismatch) && !errors.Is(err, store.ErrInconsistent) {
					t.Fatalf("got %v, want ErrHeadMismatch or ErrInconsistent", err)
				}
				return
			}
			if err != nil || done != 7 || total != 7 {
				t.Fatalf("audit of a sound log: %v after %d of %d leaves", err, done, total)
			}
		})
	}
}

func TestAuditOfALogThatGrows(t *testing.T) {
	l := logtest.New(t)
	l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"), l.AddKey(t, "b"))
	g, issue := l.Issue(t, "a")
	l.Append(t, logtest.Time, issue)
	err := logsign.Audit(t.Context(), l.Store, l.Signer, func(int64, int64) {
		l.Append(t, logtest.Time, logtest.Register("second", "second.test"), l.RevokeKey("b", logtest.Time),
			l.RevokeGrant(t, g, "a", logtest.Time))
	})
	if err != nil || leaves(t, l) != 7 {
		t.Fatalf("got %v with %d leaves", err, leaves(t, l))
	}
}
