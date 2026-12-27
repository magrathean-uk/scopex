package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (t *transaction) LeafCount() (int64, error) {
	var size int64
	err := t.row("SELECT COALESCE(MAX(idx)+1,0) FROM leaves").Scan(&size)
	return size, storageError(err)
}

func (t *transaction) Leaf(index int64) ([]byte, error) {
	var data []byte
	err := t.row("SELECT body FROM leaves WHERE idx = ?", index).Scan(&data)
	return data, storageError(err)
}

func (t *transaction) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	// Batch proof reads, keeping short lookups simple and the SQL bounded.
	// IN drops duplicates and ORDER BY sorts, so only batch increasing indices.
	batch := len(indices) >= 4 && len(indices) <= 128
	for i := 1; batch && i < len(indices); i++ {
		batch = indices[i-1] < indices[i]
	}
	var rows *sql.Rows
	if batch {
		args := make([]any, len(indices))
		for i, index := range indices {
			args[i] = index
		}
		query := "SELECT idx, hash FROM hashes WHERE idx IN (?" + strings.Repeat(",?", len(args)-1) + ") ORDER BY idx"
		var err error
		rows, err = t.tx.QueryContext(t.ctx, query, args...)
		if err != nil {
			return nil, storageError(err)
		}
		defer rows.Close()
	}
	out := make([]tlog.Hash, len(indices))
	for i, index := range indices {
		var data []byte
		if rows == nil {
			if err := t.row("SELECT hash FROM hashes WHERE idx = ?", index).Scan(&data); err != nil {
				return nil, storageError(err)
			}
		} else {
			if !rows.Next() {
				if err := rows.Err(); err != nil {
					return nil, storageError(err)
				}
				return nil, ErrNotFound
			}
			var got int64
			if err := rows.Scan(&got, &data); err != nil {
				return nil, storageError(err)
			}
			if got != index {
				return nil, ErrNotFound
			}
		}
		if len(data) != len(out[i]) {
			return nil, errors.New("invalid stored Merkle hash")
		}
		out[i] = tlog.Hash(data)
	}
	if rows != nil {
		if err := rows.Close(); err != nil {
			return nil, storageError(err)
		}
	}
	return out, nil
}

// record loads a leaf and compares it with its stored hash, because the signed
// tree is made from the hashes and says nothing about a body that no longer
// matches. Somebody who changed the hash as well is not noticed here: see proven.
func (t *transaction) record(index int64) (Record, error) {
	raw, err := t.Leaf(index)
	if err != nil {
		return Record{}, err
	}
	changed := fmt.Errorf("%w: leaf %d does not match its tree hash", ErrInconsistent, index)
	hashes, err := t.ReadHashes([]int64{merkle.StoredHashIndex(0, index)})
	if errors.Is(err, ErrNotFound) || (err == nil && hashes[0] != merkle.RecordHash(raw)) {
		return Record{}, changed
	}
	if err != nil {
		return Record{}, err
	}
	entry, err := tlog.DecodeEntry(raw)
	return Record{Index: index, Entry: entry}, err
}

// proven refuses leaves that are not in the tree of the newest checkpoint. Every
// leaf that decides whether something may be added to the log goes through it. A
// leaf that the checkpoint does not cover yet cannot be proved and passes. The
// signer refuses a log that had such leaves before the change.
func (t *transaction) proven(records ...Record) error {
	cp, err := t.LatestCheckpoint()
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.Index >= cp.Head.Size {
			continue
		}
		proof, err := tlog.ProveInclusion(t, cp.Head.Size, r.Index)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if err != nil || tlog.VerifyInclusion(cp.Head, r.Entry, proof) != nil {
			return fmt.Errorf("%w: leaf %d is not in the signed tree", ErrInconsistent, r.Index)
		}
	}
	return nil
}

// indexed loads the leaf that a row points to. The leaves are the record that is
// signed, so a row that points to another leaf is refused.
func (t *transaction) indexed(index int64, belongs func(tlog.Entry) bool) (Record, error) {
	r, err := t.record(index)
	if errors.Is(err, ErrNotFound) || (err == nil && !belongs(r.Entry)) {
		return Record{}, ErrInconsistent
	}
	return r, err
}

func (t *transaction) revocation(subject Record, index sql.NullInt64, belongs func(tlog.Entry) bool) (*Record, error) {
	if !index.Valid {
		return nil, nil
	}
	if index.Int64 <= subject.Index {
		return nil, ErrInconsistent
	}
	r, err := t.indexed(index.Int64, belongs)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (t *transaction) indices(query string, args ...any) ([]int64, error) {
	rows, err := t.tx.QueryContext(t.ctx, query, args...)
	if err != nil {
		return nil, storageError(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var index int64
		if err := rows.Scan(&index); err != nil {
			return nil, storageError(err)
		}
		out = append(out, index)
	}
	return out, storageError(rows.Err())
}

func (t *transaction) Organisation(orgID string) (Organisation, error) {
	var result Organisation
	var index int64
	err := t.row("SELECT register_idx, evidence FROM organisations WHERE id = ?", orgID).
		Scan(&index, &result.Evidence)
	if err != nil {
		return Organisation{}, storageError(err)
	}
	result.Record, err = t.indexed(index, func(e tlog.Entry) bool {
		return e.Type == tlog.OrgRegister && e.OrgID == orgID
	})
	return result, err
}

func (t *transaction) Registrations() ([]Record, error) {
	indices, err := t.indices("SELECT register_idx FROM organisations ORDER BY register_idx")
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(indices))
	for _, index := range indices {
		r, err := t.indexed(index, func(e tlog.Entry) bool { return e.Type == tlog.OrgRegister })
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (t *transaction) DomainHolders() (map[string]string, error) {
	version, err := t.schema()
	if err != nil {
		return nil, err
	}
	if version < 2 {
		return nil, ErrNotFound
	}
	rows, err := t.tx.QueryContext(t.ctx, "SELECT domain, org_id FROM organisation_domains")
	if err != nil {
		return nil, storageError(err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var domain, orgID string
		if err := rows.Scan(&domain, &orgID); err != nil {
			return nil, storageError(err)
		}
		out[domain] = orgID
	}
	return out, storageError(rows.Err())
}

// Each column holds the positions of one kind of leaf.
var orgLeafQueries = []string{
	"SELECT register_idx FROM organisations WHERE id = ? AND register_idx >= ? AND register_idx < ? ORDER BY register_idx LIMIT ?",
	"SELECT add_idx FROM signer_keys WHERE org_id = ? AND add_idx >= ? AND add_idx < ? ORDER BY add_idx LIMIT ?",
	"SELECT revoke_idx FROM signer_keys WHERE org_id = ? AND revoke_idx >= ? AND revoke_idx < ? ORDER BY revoke_idx LIMIT ?",
	"SELECT issue_idx FROM grants WHERE org_id = ? AND issue_idx >= ? AND issue_idx < ? ORDER BY issue_idx LIMIT ?",
	"SELECT revoke_idx FROM grants WHERE org_id = ? AND revoke_idx >= ? AND revoke_idx < ? ORDER BY revoke_idx LIMIT ?",
}

func (t *transaction) OrgLeaves(orgID string, from, to int64, limit int) ([]int64, error) {
	if limit < 1 {
		return nil, nil
	}
	var all []int64
	for _, query := range orgLeafQueries {
		found, err := t.indices(query, orgID, from, to, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	slices.Sort(all)
	return all[:min(len(all), limit)], nil
}

func (t *transaction) Key(orgID, keyID string) (Key, error) {
	var index int64
	var revoked sql.NullInt64
	var stored []byte
	err := t.row("SELECT add_idx, revoke_idx, fingerprint FROM signer_keys WHERE org_id = ? AND key_id = ?", orgID, keyID).
		Scan(&index, &revoked, &stored)
	if err != nil {
		return Key{}, storageError(err)
	}
	r, err := t.indexed(index, func(e tlog.Entry) bool {
		return e.Type == tlog.KeyAdd && e.OrgID == orgID && e.KeyID == keyID
	})
	if err != nil {
		return Key{}, err
	}
	// The fingerprint keeps an organisation from enrolling one key twice.
	if fingerprint, err := sig.KeyFingerprint(r.Entry.Alg, r.Entry.PublicKey); err != nil || !bytes.Equal(stored, fingerprint[:]) {
		return Key{}, ErrInconsistent
	}
	revoke, err := t.revocation(r, revoked, func(e tlog.Entry) bool { return tlog.SameKey(r.Entry, e) })
	return Key{Record: r, Revocation: revoke}, err
}

func (t *transaction) GrantStatus(orgID string, digest canon.Digest) (Record, *Record, error) {
	var index int64
	var revoked sql.NullInt64
	err := t.row("SELECT issue_idx, revoke_idx FROM grants WHERE org_id = ? AND digest = ?", orgID, digest[:]).
		Scan(&index, &revoked)
	if err != nil {
		return Record{}, nil, storageError(err)
	}
	return t.grantLeaves(index, revoked, orgID, digest)
}

func (t *transaction) grantLeaves(index int64, revoked sql.NullInt64, orgID string, digest canon.Digest) (Record, *Record, error) {
	belongs := func(kind tlog.EntryType) func(tlog.Entry) bool {
		return func(e tlog.Entry) bool {
			return e.Type == kind && e.OrgID == orgID && e.GrantDigest == digest
		}
	}
	issue, err := t.indexed(index, belongs(tlog.GrantIssue))
	if err != nil {
		return Record{}, nil, err
	}
	revocation, err := t.revocation(issue, revoked, belongs(tlog.GrantRevoke))
	if err != nil {
		return Record{}, nil, err
	}
	return issue, revocation, nil
}

func (t *transaction) Grant(grantID string) (IssuedGrant, error) {
	issued, err := t.loadGrant(t.row("SELECT org_id, issue_idx, body, signatures, revoke_idx FROM grants WHERE id = ?", grantID))
	if err == nil && issued.Grant.GrantID != grantID {
		return IssuedGrant{}, ErrInconsistent
	}
	return issued, err
}

func (t *transaction) GrantByDigest(orgID string, digest canon.Digest) (IssuedGrant, error) {
	issued, err := t.loadGrant(t.row("SELECT org_id, issue_idx, body, signatures, revoke_idx FROM grants WHERE org_id = ? AND digest = ?",
		orgID, digest[:]))
	if err == nil && issued.Entry.GrantDigest != digest {
		return IssuedGrant{}, ErrInconsistent
	}
	return issued, err
}

func (t *transaction) loadGrant(row *sql.Row) (IssuedGrant, error) {
	var orgID string
	var index int64
	var revoked sql.NullInt64
	var raw, encodedSigs []byte
	if err := row.Scan(&orgID, &index, &raw, &encodedSigs, &revoked); err != nil {
		return IssuedGrant{}, storageError(err)
	}
	r, revoke, err := t.grantLeaves(index, revoked, orgID, canon.Sum(raw))
	if err != nil {
		return IssuedGrant{}, err
	}
	g, err := grant.Decode(raw)
	if err != nil {
		return IssuedGrant{}, err
	}
	var signatures []sig.Envelope
	err = canon.Decode(encodedSigs, &signatures)
	if err == nil {
		err = sig.ValidateSet(signatures)
	}
	if err != nil {
		return IssuedGrant{}, fmt.Errorf("%w: the signatures of a grant are damaged: %w", ErrInconsistent, err)
	}
	return IssuedGrant{Record: r, Grant: g, Signatures: signatures, Revocation: revoke}, nil
}

func (t *transaction) LatestCheckpoint() (Checkpoint, error) {
	return loadCheckpoint(t.row("SELECT size, signed, extras FROM checkpoints ORDER BY size DESC, serial DESC LIMIT 1"))
}

func (t *transaction) Checkpoint(size int64) (Checkpoint, error) {
	return loadCheckpoint(t.row("SELECT size, signed, extras FROM checkpoints WHERE size = ? ORDER BY serial DESC LIMIT 1", size))
}

func (t *transaction) NextCheckpoint(serial int64) (Checkpoint, int64, error) {
	var next int64
	if err := t.row("SELECT serial FROM checkpoints WHERE serial > ? ORDER BY serial LIMIT 1", serial).Scan(&next); err != nil {
		return Checkpoint{}, 0, storageError(err)
	}
	cp, err := loadCheckpoint(t.row("SELECT size, signed, extras FROM checkpoints WHERE serial = ?", next))
	return cp, next, err
}

// loadCheckpoint refuses a row that does not hold what was saved. The size column
// decides which checkpoint is the newest, so it must be the signed size.
func loadCheckpoint(row *sql.Row) (Checkpoint, error) {
	var cp Checkpoint
	var size int64
	var extras []byte
	if err := row.Scan(&size, &cp.Signed, &extras); err != nil {
		return Checkpoint{}, storageError(err)
	}
	head, err := tlog.ReadCheckpoint(cp.Signed)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: a saved checkpoint is damaged: %w", ErrInconsistent, err)
	}
	if head.Size != size {
		return Checkpoint{}, fmt.Errorf("%w: a saved checkpoint is filed under another size than it was signed for", ErrInconsistent)
	}
	cp.Head = head
	if err := canon.Decode(extras, &cp.Extras); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: the evidence saved with a checkpoint is damaged: %w", ErrInconsistent, err)
	}
	return cp, nil
}

func (t *transaction) RowCounts(size int64) (RowCounts, error) {
	leaves, err := t.LeafCount()
	if err != nil {
		return RowCounts{}, err
	}
	counts := RowCounts{Records: make(map[tlog.EntryType]int64)}
	for kind, query := range map[tlog.EntryType]string{
		tlog.OrgRegister: "SELECT COUNT(*) FROM organisations WHERE register_idx < ? OR register_idx >= ?",
		tlog.KeyAdd:      "SELECT COUNT(*) FROM signer_keys WHERE add_idx < ? OR add_idx >= ?",
		tlog.KeyRevoke:   "SELECT COUNT(*) FROM signer_keys WHERE revoke_idx < ? OR revoke_idx >= ?",
		tlog.GrantIssue:  "SELECT COUNT(*) FROM grants WHERE issue_idx < ? OR issue_idx >= ?",
		tlog.GrantRevoke: "SELECT COUNT(*) FROM grants WHERE revoke_idx < ? OR revoke_idx >= ?",
	} {
		var count int64
		// A row that points behind the last leaf counts too: no leaf stands behind it.
		if err := t.row(query, size, leaves).Scan(&count); err != nil {
			return RowCounts{}, storageError(err)
		}
		counts.Records[kind] = count
	}
	err = t.row("SELECT COALESCE(MAX(idx)+1,0) FROM hashes").Scan(&counts.Hashes)
	return counts, storageError(err)
}
