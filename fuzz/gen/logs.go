package main

import (
	"slices"
	"time"

	"github.com/magrathean-uk/scopex/fuzz/fixture"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// memoryLog takes entries in any order, as a dishonest operator could write them. The store refuses such logs.
type memoryLog struct {
	leaves [][]byte
	hashes []tlog.Hash
}

func (l *memoryLog) LeafCount() (int64, error)        { return int64(len(l.leaves)), nil }
func (l *memoryLog) Leaf(index int64) ([]byte, error) { return l.leaves[index], nil }

func (l *memoryLog) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indices))
	for i, index := range indices {
		out[i] = l.hashes[index]
	}
	return out, nil
}

func (l *memoryLog) AppendLeaf(_ int64, leaf []byte, hashes []tlog.Hash) error {
	l.leaves, l.hashes = append(l.leaves, leaf), append(l.hashes, hashes...)
	return nil
}

// evidenceLog is a log that holds just the entries of one bundle, in this order.
type evidenceLog struct {
	*bundle.Bundle
	order []*bundle.EntryProof
	at    time.Time
}

// revokeKey adds a revocation of the last signer's key at a position of the log.
func (l *evidenceLog) revokeKey(position int, at time.Time) *tlog.Entry {
	key := &l.Keys[len(l.Keys)-1]
	entry := key.Enrolment.Entry
	entry.Type, entry.RevokedAt = tlog.KeyRevoke, at
	key.Revocation = &bundle.EntryProof{Entry: entry}
	l.order = slices.Insert(l.order, position, key.Revocation)
	return &key.Revocation.Entry
}

// relogged changes the log evidence of a bundle and writes it to a new log of the genuine log key. All proofs
// and the checkpoint are valid, so only a check of what the entries say can refuse the result.
func relogged(wire []byte, logKey string, change func(*evidenceLog)) ([]byte, error) {
	return tampered(wire, func(b *bundle.Bundle, _ canon.Digest) {
		l := evidenceLog{Bundle: b, order: []*bundle.EntryProof{&b.Organisation}, at: fixture.Time}
		for i := range b.Keys {
			l.order = append(l.order, &b.Keys[i].Enrolment)
		}
		l.order = append(l.order, &b.Issue)
		change(&l)
		log := &memoryLog{}
		for _, logged := range l.order {
			if _, err := tlog.Append(log, logged.Entry); err != nil {
				panic(err)
			}
		}
		head, signed, err := tlog.NewCheckpoint(log, fixture.LogOrigin, logKey, l.at)
		if err != nil {
			panic(err)
		}
		b.Checkpoint = string(signed)
		for i, logged := range l.order {
			if logged.Proof, err = tlog.ProveInclusion(log, head.Size, int64(i)); err != nil {
				panic(err)
			}
		}
	})
}

// dishonestLogs are changes to the log of the bundle two-signers: organisation, two keys, issue. Each breaks one
// rule only. What concerns a key is wrong for the second one, so that a check of the first alone does not do.
var dishonestLogs = map[string]func(*evidenceLog){
	"org-of-another-org":     func(l *evidenceLog) { l.Organisation.Entry.OrgID = "second-org" },
	"org-without-domain":     func(l *evidenceLog) { l.Organisation.Entry.Domains = []string{"other.test"} },
	"org-other-evidence":     func(l *evidenceLog) { l.Organisation.Entry.EvidenceDigest = canon.Sum([]byte("another tenant")) },
	"issue-of-another-org":   func(l *evidenceLog) { l.Issue.Entry.OrgID = "second-org" },
	"issue-of-another-grant": func(l *evidenceLog) { l.Issue.Entry.GrantDigest = canon.Sum([]byte("another grant")) },
	"issue-at-another-time":  func(l *evidenceLog) { l.Issue.Entry.IssuedAt = l.Grant.IssuedAt.Add(time.Second) },
	"issue-by-one-signer":    func(l *evidenceLog) { l.Issue.Entry.SignerKeyIDs = []string{"signer-1"} },
	"issue-after-checkpoint": func(l *evidenceLog) { l.at = l.Grant.IssuedAt.Add(-time.Second) },
	"key-of-another-org":     func(l *evidenceLog) { l.Keys[1].Enrolment.Entry.OrgID = "second-org" },
	"key-before-org":         func(l *evidenceLog) { l.order[0], l.order[1], l.order[2] = l.order[2], l.order[0], l.order[1] },
	"key-after-issue":        func(l *evidenceLog) { l.order[2], l.order[3] = l.order[3], l.order[2] },
	"key-added-after-issue":  func(l *evidenceLog) { l.Keys[1].Enrolment.Entry.AddedAt = l.Grant.IssuedAt.Add(time.Second) },
	"key-under-two-ids": func(l *evidenceLog) {
		l.Keys[1].Enrolment.Entry.PublicKey = l.Keys[0].Enrolment.Entry.PublicKey
		l.Signatures[1].Signature = l.Signatures[0].Signature
	},
	"key-revoked-before-issue":      func(l *evidenceLog) { l.revokeKey(3, l.Grant.IssuedAt.Add(time.Minute)) },
	"key-revoked-at-issue":          func(l *evidenceLog) { l.revokeKey(4, l.Grant.IssuedAt) },
	"key-revoked-before-added":      func(l *evidenceLog) { l.revokeKey(1, l.Grant.IssuedAt.Add(time.Minute)) },
	"key-revoked-after-checkpoint":  func(l *evidenceLog) { l.revokeKey(4, l.at.Add(time.Second)) },
	"key-revocation-of-another-key": func(l *evidenceLog) { l.revokeKey(4, l.Grant.IssuedAt.Add(time.Minute)).KeyID = "signer-3" },
	"grant-for-another-log": func(l *evidenceLog) {
		l.Grant.LogOrigin = "other.example.test/scopex"
		digest, err := l.Grant.Digest()
		if err != nil {
			panic(err)
		}
		l.Issue.Entry.GrantDigest = digest
		for i, seed := range []byte{2, 5} {
			l.Signatures[i], err = sig.Sign(l.Signatures[i].KeyID, seedKey(seed), sig.PurposeGrant, digest)
			if err != nil {
				panic(err)
			}
		}
	},
}
