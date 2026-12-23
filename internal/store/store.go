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

	ErrNoDatabase = errors.New("the database file does not exist; check the path")
	ErrNotScopex  = errors.New("the file is not a Scopex database; it was left unchanged")
	ErrLeased     = errors.New("another process is writing to this database; stop it first")

	// ErrInconsistent reports a row that does not match its log leaf, or a leaf
	// that does not match the tree. Nothing may be answered or signed from them.
	ErrInconsistent = errors.New("stored index does not match the log")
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

// RowCounts says how much the tables hold, for a comparison with the leaves.
type RowCounts struct {
	// Records counts the rows that show an entry of each type.
	Records map[tlog.EntryType]int64
	// Hashes is the position after the last tree hash.
	Hashes int64
}

// Reader exposes the log and its private projections to the trusted service.
// Each Record has been compared with the stored hash of its leaf. Whether that
// hash is part of a signed tree shows only in an inclusion proof, which a Writer
// checks for the leaves that a change relies on, and package evidence hands out.
type Reader interface {
	tlog.Reader
	Organisation(orgID string) (Organisation, error)
	Key(orgID, keyID string) (Key, error)
	Grant(grantID string) (IssuedGrant, error)
	GrantByDigest(orgID string, digest canon.Digest) (IssuedGrant, error)
	// GrantStatus returns the issue leaf and the revocation leaf, if any. It does
	// not load the private grant, whose size the caller does not control.
	GrantStatus(orgID string, digest canon.Digest) (issue Record, revocation *Record, err error)
	// Registrations returns every org.register leaf in log order.
	Registrations() ([]Record, error)
	// DomainHolders returns the organisation that holds each registered domain. A
	// database that has no such table yet is ErrNotFound: its first Update makes
	// the table from the leaves.
	DomainHolders() (map[string]string, error)
	// OrgLeaves returns up to limit positions of the organisation's leaves in
	// the range from <= position < to, in ascending order.
	OrgLeaves(orgID string, from, to int64, limit int) ([]int64, error)
	LatestCheckpoint() (Checkpoint, error)
	Checkpoint(size int64) (Checkpoint, error)
	// NextCheckpoint returns the first saved checkpoint with a serial number
	// after the given one, and its number. After the last it is ErrNotFound.
	NextCheckpoint(serial int64) (Checkpoint, int64, error)
	// RowCounts leaves out the records of the leaves from size on.
	RowCounts(size int64) (RowCounts, error)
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
