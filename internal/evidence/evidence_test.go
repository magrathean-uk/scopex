package evidence_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/logsign/logtest"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// grantLog is a log with a grant signed by key "a", and with a key "b" of the
// same organisation that signed nothing.
func grantLog(t *testing.T) (l *logtest.Log, grantID string, q verify.RevocationQuery, revoke func(store.Writer) error) {
	t.Helper()
	l = logtest.New(t)
	l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"), l.AddKey(t, "b"))
	g, issue := l.Issue(t, "a")
	cp := l.Append(t, logtest.Time, issue)
	q = verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: logtest.OrgID, GrantDigest: logtest.Digest(t, g),
		SignerKeyIDs: []string{"a"}, From: cp.Head.Size}
	return l, g.GrantID, q, l.RevokeGrant(t, g, "b", logtest.Time)
}

func status(t *testing.T, l *logtest.Log, q verify.RevocationQuery, signer *logsign.Signer) (verify.RevocationStatus, error) {
	t.Helper()
	return evidence.Revocations{Store: l.Store, Signer: signer, Now: func() time.Time { return logtest.Time }}.
		LookupRevocations(t.Context(), q)
}

func TestStatus(t *testing.T) {
	l, _, q, revoke := grantLog(t)
	absence := func(s verify.RevocationStatus, size int64, grant bool, keys []string) {
		t.Helper()
		want, err := verify.AbsenceNote(s.Checkpoint, size, q, grant, keys)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := note.NewVerifier(l.Signer.VerifierKey())
		if err != nil {
			t.Fatal(err)
		}
		if got, err := note.Open([]byte(s.NotRevoked), note.VerifierList(verifier)); err != nil || got.Text != want {
			t.Errorf("unexpected absence statement %q (%v)", s.NotRevoked, err)
		}
	}
	s, err := status(t, l, q, l.Signer)
	if err != nil || len(s.Revocations) != 0 || s.RevokingKey != nil {
		t.Fatalf("a grant in force gave %+v (%v)", s, err)
	}
	absence(s, 4, true, []string{"a"})
	if s, err := status(t, l, q, nil); err != nil || s.NotRevoked != "" || len(s.Revocations) != 0 {
		t.Errorf("without a signer nothing may be said about absence: %+v (%v)", s, err)
	}

	l.Append(t, logtest.Time, revoke)
	for _, signer := range []*logsign.Signer{l.Signer, nil} {
		s, err := status(t, l, q, signer)
		if err != nil || len(s.Revocations) != 1 || s.RevokingKey == nil {
			t.Fatalf("a revoked grant gave %+v (%v)", s, err)
		}
		head, err := tlog.VerifyCheckpoint([]byte(s.Checkpoint), logtest.Origin, l.Signer.VerifierKey())
		if err != nil {
			t.Fatal(err)
		}
		// The revoking key signed no grant, so only this answer can prove it.
		key := s.RevokingKey
		if key.Entry.Type != tlog.KeyAdd || key.Entry.KeyID != "b" || s.Revocations[0].Entry.RevocationSignature.KeyID != "b" ||
			tlog.VerifyInclusion(head, key.Entry, key.Proof) != nil ||
			tlog.VerifyInclusion(head, s.Revocations[0].Entry, s.Revocations[0].Proof) != nil {
			t.Errorf("the revoking key is not proved: %+v", key)
		}
		if signer != nil {
			absence(s, 5, false, []string{"a"})
		}
	}

	l.Append(t, logtest.Time, l.RevokeKey("a", logtest.Time.Add(time.Second)))
	s, err = status(t, l, q, l.Signer)
	if err != nil || len(s.Revocations) != 2 || s.NotRevoked != "" {
		t.Errorf("with everything revoked there is no absence to state: %+v (%v)", s, err)
	}
}

func TestStatusQueryMustMatchTheGrant(t *testing.T) {
	l, _, q, _ := grantLog(t)
	for name, change := range map[string]func(*verify.RevocationQuery){
		"other signer":            func(q *verify.RevocationQuery) { q.SignerKeyIDs = []string{"b"} },
		"no signer":               func(q *verify.RevocationQuery) { q.SignerKeyIDs = nil },
		"tree before the grant":   func(q *verify.RevocationQuery) { q.From = 3 },
		"tree larger than stored": func(q *verify.RevocationQuery) { q.From = 5 },
	} {
		changed := q
		changed.SignerKeyIDs = slices.Clone(q.SignerKeyIDs)
		change(&changed)
		if _, err := status(t, l, changed, l.Signer); !errors.Is(err, evidence.ErrRevocationQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
	q.GrantDigest[0] ^= 1
	if _, err := status(t, l, q, l.Signer); !errors.Is(err, store.ErrNotFound) || !errors.Is(err, evidence.ErrUnknownGrant) {
		t.Errorf("unknown grant: %v", err)
	}
	q.GrantDigest[0] ^= 1
	l.Exec(t, "DELETE FROM signer_keys WHERE key_id = 'a'")
	if _, err := status(t, l, q, l.Signer); !errors.Is(err, store.ErrNotFound) || errors.Is(err, evidence.ErrUnknownGrant) {
		t.Errorf("a missing signer key is not a missing grant: %v", err)
	}
}

// countedStore counts how often each grant and key is read.
type countedStore struct {
	store.Store
	reads map[string]int
}

type countedReader struct {
	store.Reader
	reads map[string]int
}

func (s countedStore) View(ctx context.Context, fn func(store.Reader) error) error {
	return s.Store.View(ctx, func(r store.Reader) error { return fn(countedReader{r, s.reads}) })
}

func (r countedReader) GrantStatus(orgID string, digest canon.Digest) (store.Record, *store.Record, error) {
	r.reads["grant"]++
	return r.Reader.GrantStatus(orgID, digest)
}

func (r countedReader) Key(orgID, keyID string) (store.Key, error) {
	r.reads["key "+keyID]++
	return r.Reader.Key(orgID, keyID)
}

func TestStatusReadsEachRecordOnce(t *testing.T) {
	for _, tc := range []struct {
		revokedBy string // Empty for a grant in force.
		want      map[string]int
	}{
		{"", map[string]int{"grant": 1, "key a": 1}},
		{"a", map[string]int{"grant": 1, "key a": 1}},
		{"b", map[string]int{"grant": 1, "key a": 1, "key b": 1}},
	} {
		t.Run("revoked by "+tc.revokedBy, func(t *testing.T) {
			l := logtest.New(t)
			l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"), l.AddKey(t, "b"))
			g, issue := l.Issue(t, "a")
			from := l.Append(t, logtest.Time, issue).Head.Size
			revocations := 0
			if tc.revokedBy != "" {
				// The signer's key is revoked too: its record serves both proofs.
				l.Append(t, logtest.Time, l.RevokeGrant(t, g, tc.revokedBy, logtest.Time), l.RevokeKey("a", logtest.Time.Add(time.Second)))
				revocations = 2
			}
			counted := countedStore{l.Store, make(map[string]int)}
			lookup := evidence.Revocations{Store: counted, Signer: l.Signer, Now: func() time.Time { return logtest.Time }}
			q := verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: logtest.OrgID, GrantDigest: logtest.Digest(t, g),
				SignerKeyIDs: []string{"a"}, From: from}
			// The second request must read again: the log can have changed.
			for range 2 {
				clear(counted.reads)
				s, err := lookup.LookupRevocations(t.Context(), q)
				if err != nil || len(s.Revocations) != revocations || (s.NotRevoked == "") != (revocations == 2) {
					t.Fatalf("got %+v (%v)", s, err)
				}
				if s.RevokingKey != nil && s.RevokingKey.Entry.KeyID != tc.revokedBy {
					t.Errorf("revoking key %q", s.RevokingKey.Entry.KeyID)
				}
				if !maps.Equal(counted.reads, tc.want) {
					t.Errorf("reads %v, want %v", counted.reads, tc.want)
				}
			}
		})
	}
}

func TestStatusIsNotSignedFromADamagedLog(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		want         error
	}{
		{"revocation row points to another leaf", "UPDATE grants SET revoke_idx = 2", store.ErrInconsistent},
		{"revocation leaf removed", "PRAGMA foreign_keys = 0; DELETE FROM leaves WHERE idx = 4", store.ErrInconsistent},
		{"revocation leaf changed", "UPDATE leaves SET body = CAST(replace(CAST(body AS TEXT), '12:00:00', '13:00:00') AS BLOB) WHERE idx = 4", store.ErrInconsistent},
		{"hash of the revocation leaf changed", "UPDATE hashes SET hash = zeroblob(32) WHERE idx = 7", store.ErrInconsistent},
		// Position 6 holds the hash over leaves 0 to 3.
		{"tree hash changed", "UPDATE hashes SET hash = zeroblob(32) WHERE idx = 6", logsign.ErrHeadMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _, q, revoke := grantLog(t)
			l.Append(t, logtest.Time, revoke)
			l.Exec(t, tc.change)
			if s, err := status(t, l, q, l.Signer); !errors.Is(err, tc.want) {
				t.Fatalf("got %+v and %v, want %v", s, err, tc.want)
			}
		})
	}
}

// The verifier has to accept what this package builds.
func TestBundleAndStatusVerify(t *testing.T) {
	l, grantID, _, revoke := grantLog(t)
	b, err := evidence.Build(t.Context(), l.Store, grantID)
	if err != nil {
		t.Fatal(err)
	}
	policy := verify.Policy{LogOrigin: logtest.Origin, LogVerifierKey: l.Signer.VerifierKey(),
		RevocationStatus: evidence.Revocations{Store: l.Store, Signer: l.Signer, Now: func() time.Time { return logtest.Time }}}
	check := func() verify.Verdict {
		return verify.Verify(t.Context(), b, logtest.Target, logtest.Time, policy, nil)
	}
	if v := check(); v.Status != verify.Valid {
		t.Fatalf("a grant in force: %+v", v)
	}
	l.Append(t, logtest.Time, revoke)
	if v := check(); v.Status != verify.Revoked || slices.Contains(v.Reasons, verify.RevocationUnverified) {
		t.Fatalf("a revoked grant: %+v", v)
	}
}

func TestBundleNeedsACheckpointThatCoversTheGrant(t *testing.T) {
	l, _, _, _ := grantLog(t)
	g, issue := l.Issue(t, "a")
	l.Append(t, logtest.Time, issue)
	if err := l.Store.View(t.Context(), func(r store.Reader) error {
		older, err := r.Checkpoint(4)
		if err != nil {
			return err
		}
		if _, err := evidence.FromSnapshot(r, g.GrantID, older); !errors.Is(err, evidence.ErrCheckpointBehind) {
			t.Errorf("got %v, want ErrCheckpointBehind", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
