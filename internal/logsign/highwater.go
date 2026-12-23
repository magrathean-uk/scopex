package logsign

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/anchor/statefile"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// HighWater is the last published head, kept in a file outside the database. An
// older copy of a database is consistent with itself, so only something outside
// it can show that the log has gone back. Continuing such a log would sign a
// second history, and "not revoked" for grants whose revocation was lost.
//
// The order is: check in the write transaction before the change, commit, record,
// and only then answer the client. A crash or a failed commit
//
//   - before the commit leaves the record and the log as they were;
//   - between the commit and the record leaves the record behind the log, which
//     Check accepts, because the log extends it, and the next Record catches up.
//
// The other order, record and then commit, would leave the record ahead of the
// log after a failed commit, and a log that never published that head would be
// refused for good. What the chosen order cannot show is a copy that lacks only
// entries whose record was still missing at the crash. Call Record at start-up
// with the checked head to keep that gap as short as the crash itself.
type HighWater struct{ Path string }

const (
	highWaterVersion = 1
	highWaterSuffix  = ".head"
)

type highWaterRecord struct {
	V      int       `json:"v"`
	Origin string    `json:"origin"`
	Size   int64     `json:"size"`
	Root   tlog.Hash `json:"root"`
	Time   time.Time `json:"time"`
}

// recording serialises the read and the replacement in Record.
var recording sync.Mutex

// HighWaterFor names the record that belongs to a database file.
func HighWaterFor(database string) HighWater { return HighWater{Path: database + highWaterSuffix} }

// Check refuses a log that is behind the record or does not extend it. A missing
// record passes: a new log and one from before the record have none. Call it in a
// write transaction, or while nothing else writes. A read snapshot can be older
// than the newest record without anything being wrong.
func (h HighWater) Check(r store.Reader, origin string) error {
	saved, err := h.read()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if saved.Origin != origin {
		return fmt.Errorf("%w: the record names another log origin", ErrRolledBack)
	}
	size, root, err := tree(r)
	if err != nil {
		return err
	}
	if size < saved.Size {
		return fmt.Errorf("%w: it has %d entries and %d were published; restore the newest database", ErrRolledBack, size, saved.Size)
	}
	return extends(r, saved, tlog.Head{Origin: origin, Size: size, Root: root}, ErrRolledBack)
}

// Record saves a head whose transaction has been committed. A smaller head is
// ignored, because a later commit may have been recorded first.
func (h HighWater) Record(head tlog.Head) error {
	recording.Lock()
	defer recording.Unlock()
	saved, err := h.read()
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case saved.Origin != head.Origin || (saved.Size == head.Size && saved.Root != head.Root):
		return ErrRolledBack
	case saved.Size >= head.Size:
		return nil
	}
	data, err := canon.Marshal(highWaterRecord{highWaterVersion, head.Origin, head.Size, head.Root, head.Time})
	if err != nil {
		return err
	}
	// A command that root runs once must not take the record from the log's user.
	if statefile.ReplaceLike(h.Path, data, strings.TrimSuffix(h.Path, highWaterSuffix)) != nil {
		return errors.New("could not save the record of the last published head beside the database; check that the folder is writable and has free space")
	}
	return nil
}

func (h HighWater) read() (tlog.Head, error) {
	raw, err := statefile.Read(h.Path, 1<<10)
	if errors.Is(err, os.ErrNotExist) {
		return tlog.Head{}, os.ErrNotExist
	}
	if errors.Is(err, os.ErrPermission) {
		return tlog.Head{}, fmt.Errorf("this user may not read the record of the last published head; run this as the owner of the database, and give that user the record if another one has it: %w", err)
	}
	var saved highWaterRecord
	if err != nil || canon.Decode(raw, &saved) != nil || saved.V != highWaterVersion || saved.Origin == "" ||
		saved.Size < 0 || saved.Size > tlog.MaxTreeSize || !grant.ValidInstant(saved.Time) {
		return tlog.Head{}, errors.New("the record of the last published head beside the database cannot be read; restore it, or remove it only if you are sure that the database is the newest one")
	}
	return tlog.Head{Origin: saved.Origin, Size: saved.Size, Root: saved.Root, Time: saved.Time}, nil
}
