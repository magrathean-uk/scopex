package store

import (
	"database/sql"
	"errors"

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

func (t *transaction) optionalRecord(index sql.NullInt64) (*Record, error) {
	if !index.Valid {
		return nil, nil
	}
	record, err := t.record(index.Int64)
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func (t *transaction) Organisation(orgID string) (Organisation, error) {
	var result Organisation
	var index int64
	err := t.row("SELECT register_idx, evidence FROM organisations WHERE id = ?", orgID).
		Scan(&index, &result.Evidence)
	if err != nil {
		return Organisation{}, storageError(err)
	}
	result.Record, err = t.record(index)
	return result, err
}

func (t *transaction) Key(orgID, keyID string) (Key, error) {
	var index int64
	var revoked sql.NullInt64
	err := t.row("SELECT add_idx, revoke_idx FROM signer_keys WHERE org_id = ? AND key_id = ?", orgID, keyID).
		Scan(&index, &revoked)
	if err != nil {
		return Key{}, storageError(err)
	}
	r, err := t.record(index)
	if err != nil {
		return Key{}, err
	}
	revoke, err := t.optionalRecord(revoked)
	return Key{Record: r, Revocation: revoke}, err
}

func (t *transaction) Grant(grantID string) (IssuedGrant, error) {
	return t.loadGrant(t.row("SELECT issue_idx, body, signatures, revoke_idx FROM grants WHERE id = ?", grantID))
}

func (t *transaction) GrantByDigest(orgID string, digest canon.Digest) (IssuedGrant, error) {
	return t.loadGrant(t.row("SELECT issue_idx, body, signatures, revoke_idx FROM grants WHERE org_id = ? AND digest = ?",
		orgID, digest[:]))
}

func (t *transaction) loadGrant(row *sql.Row) (IssuedGrant, error) {
	var index int64
	var revoked sql.NullInt64
	var raw, encodedSigs []byte
	if err := row.Scan(&index, &raw, &encodedSigs, &revoked); err != nil {
		return IssuedGrant{}, storageError(err)
	}
	r, err := t.record(index)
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
	revoke, err := t.optionalRecord(revoked)
	return IssuedGrant{Record: r, Grant: g, Signatures: signatures, Revocation: revoke}, err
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
