package evidence_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/logsign/logtest"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// grantLog is a log with a grant signed by key "a", and with a key "b" of the
// same organisation that signed nothing.
func grantLog(t *testing.T) (l *logtest.Log, q verify.RevocationQuery, revoke func(store.Writer) error) {
	t.Helper()
	l = logtest.New(t)
	l.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), l.AddKey(t, "a"), l.AddKey(t, "b"))
	g, issue := l.Issue(t, "a")
	cp := l.Append(t, logtest.Time, issue)
	q = verify.RevocationQuery{V: verify.RevocationStatusVersion, OrgID: logtest.OrgID, GrantDigest: logtest.Digest(t, g),
		SignerKeyIDs: []string{"a"}, From: cp.Head.Size}
	return l, q, l.RevokeGrant(t, g, "b", logtest.Time)
}

func status(t *testing.T, l *logtest.Log, q verify.RevocationQuery, signer *logsign.Signer) (verify.RevocationStatus, error) {
	t.Helper()
	return evidence.Revocations{Store: l.Store, Signer: signer, Now: func() time.Time { return logtest.Time }}.
		LookupRevocations(t.Context(), q)
}

func TestStatus(t *testing.T) {
	l, q, revoke := grantLog(t)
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

	// The signer's own key revoked the grant and is revoked: its one record serves both proofs.
	own := logtest.New(t)
	own.Append(t, logtest.Time, logtest.Register(logtest.OrgID, "example.test"), own.AddKey(t, "a"))
	g, issue := own.Issue(t, "a")
	q.From = own.Append(t, logtest.Time, issue).Head.Size
	q.GrantDigest = logtest.Digest(t, g)
	own.Append(t, logtest.Time, own.RevokeGrant(t, g, "a", logtest.Time), own.RevokeKey("a", logtest.Time.Add(time.Second)))
	s, err = status(t, own, q, own.Signer)
	if err != nil || len(s.Revocations) != 2 || s.NotRevoked != "" || s.RevokingKey == nil || s.RevokingKey.Entry.KeyID != "a" {
		t.Errorf("revoked by the signer's key: %+v (%v)", s, err)
	}
}

func TestStatusQueryMustMatchTheGrant(t *testing.T) {
	l, q, _ := grantLog(t)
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
			l, q, revoke := grantLog(t)
			l.Append(t, logtest.Time, revoke)
			l.Exec(t, tc.change)
			if s, err := status(t, l, q, l.Signer); !errors.Is(err, tc.want) {
				t.Fatalf("got %+v and %v, want %v", s, err, tc.want)
			}
		})
	}
}

func TestBundleNeedsACheckpointThatCoversTheGrant(t *testing.T) {
	l, _, _ := grantLog(t)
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
