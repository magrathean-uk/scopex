package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"modernc.org/sqlite"
)

// Primary SQLite result codes. An extended code holds one in its low byte.
const (
	codeError        = 1
	codeBusy         = 5
	codeReadOnly     = 8
	codeIO           = 10
	codeCorrupt      = 11
	codeFull         = 13
	codeCantOpen     = 14
	codeConstraint   = 19
	codeNotADatabase = 26
)

// Error is a failure that SQLite reported. It carries the result code only,
// because SQLite's own text can quote stored values.
type Error struct{ Code int }

func (e *Error) Error() string {
	return fmt.Sprintf("database operation failed: SQLite error %d (%s)", e.Code, codeName(e.Code))
}

func codeName(code int) string {
	for _, c := range []int{code, code & 0xff} {
		// The driver describes a code as "text (SQLITE_NAME)".
		if text, ok := strings.CutSuffix(sqlite.ErrorCodeString[c], ")"); ok {
			return text[strings.LastIndexByte(text, '(')+1:]
		}
	}
	return "unknown"
}

// WriteFailure reports an error after which the database cannot be written until
// an operator acts: a full disk, an I/O error, a damaged or a read-only file.
func WriteFailure(err error) bool {
	var failure *Error
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Code & 0xff {
	case codeFull, codeIO, codeCorrupt, codeReadOnly, codeNotADatabase:
		return true
	}
	return false
}

// hasCode tests the primary result code of an error from the driver.
func hasCode(err error, code int) bool {
	var failure *sqlite.Error
	return errors.As(err, &failure) && failure.Code()&0xff == code
}

func storageError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if hasCode(err, codeConstraint) {
		return ErrConflict
	}
	var failure *sqlite.Error
	if errors.As(err, &failure) {
		return &Error{Code: failure.Code()}
	}
	return errors.New("database operation failed")
}
