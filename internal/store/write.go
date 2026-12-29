package store

import (
	"errors"
	"slices"

	merkle "golang.org/x/mod/sumdb/tlog"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type logAppender struct{ *transaction }

func (t logAppender) AppendLeaf(index int64, leaf []byte, hashes []tlog.Hash) error {
	if err := t.exec("INSERT INTO leaves(idx, body) VALUES (?, ?)", index, leaf); err != nil {
		return err
	}
	first := merkle.StoredHashCount(index)
	for i, hash := range hashes {
		if err := t.exec("INSERT INTO hashes(idx, hash) VALUES (?, ?)", first+int64(i), hash[:]); err != nil {
			return err
		}
	}
	return nil
}

func (t *transaction) failed(err error) {
	if err != nil && t.failure == nil {
		t.failure = err
	}
}

// RegisterOrg stores optional private identity evidence and appends its public
// commitment. A domain that another organisation holds is ErrConflict: the leaf
// could never be taken back.
func (t *transaction) RegisterOrg(e tlog.Entry, evidence []byte) (index int64, err error) {
	defer func() { t.failed(err) }()
	if e.Type != tlog.OrgRegister || len(evidence) > MaxEvidenceBytes ||
		(len(evidence) != 0 && canon.Sum(evidence) != e.EvidenceDigest) {
		return 0, errors.New("invalid organisation registration or evidence")
	}
	index, err = tlog.Append(logAppender{t}, e)
	if err != nil {
		return 0, err
	}
	if err := t.exec("INSERT INTO organisations(id, register_idx, evidence) VALUES (?, ?, ?)",
		e.OrgID, index, evidence); err != nil {
		return 0, err
	}
	for _, domain := range e.Domains {
		if err := t.exec("INSERT INTO organisation_domains(domain, org_id) VALUES (?, ?)", domain, e.OrgID); err != nil {
			return 0, err
		}
	}
	return index, nil
}

func (t *transaction) AddKey(e tlog.Entry) (index int64, err error) {
	defer func() { t.failed(err) }()
	if e.Type != tlog.KeyAdd {
		return 0, errors.New("expected a key enrolment entry")
	}
	fingerprint, err := sig.KeyFingerprint(e.Alg, e.PublicKey)
	if err != nil {
		return 0, err
	}
	index, err = tlog.Append(logAppender{t}, e)
	if err != nil {
		return 0, err
	}
	return index, t.exec("INSERT INTO signer_keys(org_id, key_id, fingerprint, add_idx) VALUES (?, ?, ?, ?)",
		e.OrgID, e.KeyID, fingerprint[:], index)
}

func (t *transaction) RevokeKey(e tlog.Entry) (index int64, err error) {
	defer func() { t.failed(err) }()
	key, err := t.Key(e.OrgID, e.KeyID)
	if err != nil {
		return 0, err
	}
	if err := t.proven(key.Record); err != nil {
		return 0, err
	}
	if key.Revocation != nil || !tlog.SameKey(key.Entry, e) {
		return 0, ErrConflict
	}
	index, err = tlog.Append(logAppender{t}, e)
	if err != nil {
		return 0, err
	}
	return index, t.exec("UPDATE signer_keys SET revoke_idx = ? WHERE org_id = ? AND key_id = ?",
		index, e.OrgID, e.KeyID)
}

func (t *transaction) IssueGrant(g grant.Grant, signatures []sig.Envelope, policy sig.WebAuthnPolicy) (index int64, err error) {
	defer func() { t.failed(err) }()
	body, err := g.Canonical()
	if err != nil {
		return 0, err
	}
	if err := g.CheckIssuable(); err != nil {
		return 0, err
	}
	switch cp, err := t.LatestCheckpoint(); {
	case err == nil && cp.Head.Origin != g.LogOrigin:
		return 0, errors.New("the grant names another log origin; create and sign a new grant for the origin of this log")
	case err != nil && !errors.Is(err, ErrNotFound):
		return 0, err
	}
	if err := sig.ValidateSet(signatures); err != nil {
		return 0, err
	}
	if !sig.ValidEd25519PublicKey(g.Tester.PublicKey) {
		return 0, errors.New("invalid tester public key")
	}
	org, err := t.Organisation(g.OrgID)
	if err != nil {
		return 0, err
	}
	if !g.DomainsVerifiedBy(org.Entry.Domains) {
		return 0, errors.New("grant claims an unregistered organisation domain")
	}
	digest, purpose := canon.Sum(body), sig.GrantPurpose(g.V)
	signerIDs := make([]string, 0, len(signatures))
	relied := []Record{org.Record}
	for _, envelope := range signatures {
		key, err := t.Key(g.OrgID, envelope.KeyID)
		if err != nil {
			return 0, err
		}
		if key.Revocation != nil || key.Entry.Alg != envelope.Alg || g.IssuedAt.Before(key.Entry.AddedAt) {
			return 0, errors.New("signer key is not eligible to issue a grant")
		}
		if err := sig.Verify(envelope, key.Entry.PublicKey, purpose, digest, policy); err != nil {
			return 0, err
		}
		signerIDs = append(signerIDs, envelope.KeyID)
		relied = append(relied, key.Record)
	}
	if err := t.proven(relied...); err != nil {
		return 0, err
	}
	slices.Sort(signerIDs)
	rawSigs, err := canon.Marshal(signatures)
	if err != nil {
		return 0, err
	}
	entry := tlog.Entry{Type: tlog.GrantIssue, OrgID: g.OrgID, GrantDigest: digest,
		SignerKeyIDs: signerIDs, IssuedAt: g.IssuedAt}
	index, err = tlog.Append(logAppender{t}, entry)
	if err != nil {
		return 0, err
	}
	return index, t.exec("INSERT INTO grants(id, org_id, digest, issue_idx, body, signatures) VALUES (?, ?, ?, ?, ?, ?)",
		g.GrantID, g.OrgID, digest[:], index, body, rawSigs)
}

func (t *transaction) RevokeGrant(e tlog.Entry, policy sig.WebAuthnPolicy) (index int64, err error) {
	defer func() { t.failed(err) }()
	if e.Type != tlog.GrantRevoke {
		return 0, errors.New("expected a grant revocation entry")
	}
	if err := e.Validate(); err != nil {
		return 0, err
	}
	issue, revoked, err := t.GrantStatus(e.OrgID, e.GrantDigest)
	if err != nil {
		return 0, err
	}
	if revoked != nil || e.RevokedAt.Before(issue.Entry.IssuedAt) {
		return 0, ErrConflict
	}
	envelope := *e.RevocationSignature
	key, err := t.Key(e.OrgID, envelope.KeyID)
	if err != nil {
		return 0, err
	}
	if err := t.proven(issue, key.Record); err != nil {
		return 0, err
	}
	if key.Revocation != nil || key.Entry.Alg != envelope.Alg || e.RevokedAt.Before(key.Entry.AddedAt) {
		return 0, errors.New("signer key is not eligible to revoke a grant")
	}
	digest, err := tlog.RevocationDigest(e.OrgID, e.GrantDigest, e.RevokedAt)
	if err != nil {
		return 0, err
	}
	// Readers still accept a revocation logged with a bare digest signature. A new
	// one is refused, so that nobody signs a bare digest again.
	if err := sig.Verify(envelope, key.Entry.PublicKey, sig.PurposeRevocation, digest, policy); err != nil {
		return 0, err
	}
	index, err = tlog.Append(logAppender{t}, e)
	if err != nil {
		return 0, err
	}
	return index, t.exec("UPDATE grants SET revoke_idx = ? WHERE org_id = ? AND digest = ?",
		index, e.OrgID, e.GrantDigest[:])
}

// SaveCheckpoint persists a locally signed checkpoint or attaches opaque evidence
// to the exact checkpoint already recorded for its size.
func (t *transaction) SaveCheckpoint(signed []byte, extras tlog.Extras) (err error) {
	defer func() { t.failed(err) }()
	head, err := tlog.ReadCheckpoint(signed)
	if err != nil {
		return err
	}
	if err := extras.Validate(); err != nil {
		return err
	}
	encoded, err := canon.Marshal(extras)
	if err != nil {
		return err
	}
	_, err = loadCheckpoint(t.row("SELECT size, signed, extras FROM checkpoints WHERE signed = ?", signed), nil)
	switch {
	case err == nil:
		return t.exec("UPDATE checkpoints SET extras = ? WHERE signed = ?", encoded, signed)
	case err != nil && !errors.Is(err, ErrNotFound):
		return err
	}
	latest, err := t.LatestCheckpoint()
	switch {
	case err == nil:
		if latest.Head.Origin != head.Origin || latest.Head.Size > head.Size ||
			latest.Head.Time.After(head.Time) || (latest.Head.Size == head.Size && latest.Head.Time.Equal(head.Time)) {
			return ErrConflict
		}
	case !errors.Is(err, ErrNotFound):
		return err
	}
	count, err := t.LeafCount()
	if err != nil {
		return err
	}
	if head.Size != count {
		return ErrConflict
	}
	root, err := tlog.Root(t, count)
	if err != nil {
		return err
	}
	if head.Root != root {
		return ErrConflict
	}
	return t.exec("INSERT INTO checkpoints(size, signed, extras) VALUES (?, ?, ?)",
		head.Size, signed, encoded)
}
