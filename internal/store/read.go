package store

import (
	"database/sql"
	"errors"
	"slices"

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
	out := make([]tlog.Hash, len(indices))
	for i, index := range indices {
		var data []byte
		if err := t.row("SELECT hash FROM hashes WHERE idx = ?", index).Scan(&data); err != nil {
			return nil, storageError(err)
		}
		if len(data) != len(out[i]) {
			return nil, errors.New("invalid stored Merkle hash")
		}
		out[i] = tlog.Hash(data)
	}
	return out, nil
}

func (t *transaction) record(index int64) (Record, error) {
	raw, err := t.Leaf(index)
	if err != nil {
		return Record{}, err
	}
	entry, err := tlog.DecodeEntry(raw)
	return Record{Index: index, Entry: entry}, err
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
	err := t.row("SELECT add_idx, revoke_idx FROM signer_keys WHERE org_id = ? AND key_id = ?", orgID, keyID).
		Scan(&index, &revoked)
	if err != nil {
		return Key{}, storageError(err)
	}
	r, err := t.indexed(index, func(e tlog.Entry) bool {
		return e.Type == tlog.KeyAdd && e.OrgID == orgID && e.KeyID == keyID
	})
	if err != nil {
		return Key{}, err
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
	if err := canon.Decode(encodedSigs, &signatures); err != nil {
		return IssuedGrant{}, err
	}
	if err := sig.ValidateSet(signatures); err != nil {
		return IssuedGrant{}, err
	}
	return IssuedGrant{Record: r, Grant: g, Signatures: signatures, Revocation: revoke}, nil
}

func (t *transaction) LatestCheckpoint() (Checkpoint, error) {
	return loadCheckpoint(t.row("SELECT signed, extras FROM checkpoints ORDER BY size DESC, serial DESC LIMIT 1"))
}

func (t *transaction) Checkpoint(size int64) (Checkpoint, error) {
	return loadCheckpoint(t.row("SELECT signed, extras FROM checkpoints WHERE size = ? ORDER BY serial DESC LIMIT 1", size))
}

func loadCheckpoint(row *sql.Row) (Checkpoint, error) {
	var cp Checkpoint
	var extras []byte
	if err := row.Scan(&cp.Signed, &extras); err != nil {
		return Checkpoint{}, storageError(err)
	}
	head, err := tlog.ReadCheckpoint(cp.Signed)
	if err != nil {
		return Checkpoint{}, err
	}
	cp.Head = head
	if err := canon.Decode(extras, &cp.Extras); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}
