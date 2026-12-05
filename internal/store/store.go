// Package store defines Scopex storage transactions and their SQLite implementation.
package store

import (
	"context"
	"errors"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const MaxEvidenceBytes = 256 << 10

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record conflicts with existing log state")
)

// Store runs each callback against one consistent snapshot or atomic write
// transaction. Readers and writers are valid only during their callback.
type Store interface {
	View(ctx context.Context, fn func(Reader) error) error
	Update(ctx context.Context, fn func(Writer) error) error
}

// Record associates a decoded entry with its zero-based leaf index.
type Record struct {
	Index int64
	Entry tlog.Entry
}

type Organisation struct {
	Record
	Evidence []byte
}

type Key struct {
	Record
	Revocation *Record
}

type IssuedGrant struct {
	Record
	Grant      grant.Grant
	Signatures []sig.Envelope
	Revocation *Record
}

type Checkpoint struct {
	Head   tlog.Head
	Signed []byte
	Extras tlog.Extras
}

// Reader exposes the log and its private projections to the trusted service.
type Reader interface {
	tlog.Reader
	Organisation(orgID string) (Organisation, error)
	Key(orgID, keyID string) (Key, error)
	Grant(grantID string) (IssuedGrant, error)
	GrantByDigest(orgID string, digest canon.Digest) (IssuedGrant, error)
	LatestCheckpoint() (Checkpoint, error)
	Checkpoint(size int64) (Checkpoint, error)
}

// Writer appends public entries and updates private projections together.
// Failed writes abort the transaction even if the callback ignores their errors.
type Writer interface {
	Reader
	RegisterOrg(entry tlog.Entry, evidence []byte) (int64, error)
	AddKey(entry tlog.Entry) (int64, error)
	RevokeKey(entry tlog.Entry) (int64, error)
	IssueGrant(g grant.Grant, signatures []sig.Envelope, policy sig.WebAuthnPolicy) (int64, error)
	RevokeGrant(entry tlog.Entry, policy sig.WebAuthnPolicy) (int64, error)
	SaveCheckpoint(signed []byte, extras tlog.Extras) error
}
