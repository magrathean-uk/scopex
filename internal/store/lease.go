package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
)

var (
	errLeaseFolder = errors.New("the folder of the database does not exist or is not a folder; check the path")
	errLeaseAccess = errors.New("could not create or open the writer lease beside the database; make its folder and the .scopexd-lease file writable for this user")
	errLeaseMode   = errors.New("the .scopexd-lease file beside the database must be a private regular file; remove access for group and others")
)

// Lease takes the exclusive right to append to the log in a database. scopexd
// holds it while it runs, and a command that appends holds it for its change.
// The lease is an SQLite write lock on a file of its own: the system releases it
// when the process dies, and readers of the log are not blocked.
func Lease(ctx context.Context, path string) (release func() error, err error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid database path")
	}
	// Resolve directory aliases before deriving the lock filename.
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if errors.Is(err, os.ErrPermission) {
		return nil, errLeaseAccess
	}
	if err != nil {
		return nil, errLeaseFolder
	}
	database := filepath.Join(dir, filepath.Base(path))
	path = database + ".scopexd-lease"
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		statefile.GiveTo(file, database)
		if file.Close() != nil {
			return nil, errLeaseAccess
		}
	case errors.Is(err, os.ErrExist):
	default:
		if info, statErr := os.Stat(dir); statErr == nil && !info.IsDir() {
			return nil, errLeaseFolder
		}
		return nil, errLeaseAccess
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errLeaseAccess
	}
	if !privateFile(info) {
		return nil, errLeaseMode
	}
	db, err := openURI(path, url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {"busy_timeout(0)"}})
	if err != nil {
		return nil, storageError(err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, leaseError(err)
	}
	// Not ctx: the lease lasts until it is released, not until ctx ends.
	lease, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		db.Close()
		return nil, leaseError(err)
	}
	return func() error { return storageError(errors.Join(lease.Rollback(), db.Close())) }, nil
}

func leaseError(err error) error {
	switch {
	case hasCode(err, codeBusy):
		return ErrLeased
	case hasCode(err, codeReadOnly), hasCode(err, codeCantOpen):
		return errLeaseAccess
	}
	return storageError(err)
}
