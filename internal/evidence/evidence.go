// Package evidence builds what verifiers check from a stored log: bundles and
// revocation status. It is apart from bundle and verify so that a program that
// only verifies carries neither the storage driver nor code that signs.
package evidence

import (
	"context"
	"errors"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

var ErrCheckpointBehind = errors.New("checkpoint does not cover the requested grant")

// Build constructs a bundle at the latest saved checkpoint in a consistent snapshot.
func Build(ctx context.Context, s store.Store, grantID string) (bundle.Bundle, error) {
	var b bundle.Bundle
	err := s.View(ctx, func(r store.Reader) error {
		checkpoint, err := r.LatestCheckpoint()
		if err != nil {
			return err
		}
		b, err = FromSnapshot(r, grantID, checkpoint)
		return err
	})
	return b, err
}

// FromSnapshot builds against a specific saved checkpoint from the same store
// transaction. It can also be used directly after issuing and signing a checkpoint.
func FromSnapshot(r store.Reader, grantID string, cp store.Checkpoint) (bundle.Bundle, error) {
	g, err := r.Grant(grantID)
	if err != nil {
		return bundle.Bundle{}, err
	}
	if g.Index >= cp.Head.Size {
		return bundle.Bundle{}, ErrCheckpointBehind
	}
	org, err := r.Organisation(g.Grant.OrgID)
	if err != nil {
		return bundle.Bundle{}, err
	}
	orgProof, err := prove(r, cp.Head.Size, org.Record)
	if err != nil {
		return bundle.Bundle{}, err
	}
	issue, err := prove(r, cp.Head.Size, g.Record)
	if err != nil {
		return bundle.Bundle{}, err
	}
	b := bundle.Bundle{V: bundle.Version, Grant: g.Grant, Signatures: g.Signatures, Organisation: orgProof, Issue: issue,
		Checkpoint: string(cp.Signed), Extras: cp.Extras, IdentityEvidence: org.Evidence}
	for _, signature := range g.Signatures {
		key, err := r.Key(g.Grant.OrgID, signature.KeyID)
		if err != nil {
			return bundle.Bundle{}, err
		}
		enrolment, err := prove(r, cp.Head.Size, key.Record)
		if err != nil {
			return bundle.Bundle{}, err
		}
		withProof := bundle.KeyProof{Enrolment: enrolment}
		if covers(cp, key.Revocation) {
			revocation, err := prove(r, cp.Head.Size, *key.Revocation)
			if err != nil {
				return bundle.Bundle{}, err
			}
			withProof.Revocation = &revocation
		}
		b.Keys = append(b.Keys, withProof)
	}
	if err := b.Validate(); err != nil {
		return bundle.Bundle{}, err
	}
	return b, nil
}

// covers reports whether there is a revocation and the checkpoint includes it.
func covers(cp store.Checkpoint, revocation *store.Record) bool {
	return revocation != nil && revocation.Index < cp.Head.Size
}

func prove(r store.Reader, size int64, record store.Record) (bundle.EntryProof, error) {
	proof, err := tlog.ProveInclusion(r, size, record.Index)
	return bundle.EntryProof{Entry: record.Entry, Proof: proof}, err
}
