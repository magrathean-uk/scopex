package anchor

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// readCounter opens SQLite connections that count the reads of the witnessed
// checkpoint and the transactions.
type readCounter struct {
	sqlite              driver.Driver
	path                string
	reads, transactions atomic.Int64
}

func (c *readCounter) Driver() driver.Driver { return c.sqlite }

func (c *readCounter) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.sqlite.Open(c.path)
	if err != nil {
		return nil, err
	}
	return countedConn{conn.(sqliteConn), c}, nil
}

type sqliteConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ExecerContext
	driver.QueryerContext
}

type countedConn struct {
	sqliteConn
	counter *readCounter
}

func (c countedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM witness_checkpoints") {
		c.counter.reads.Add(1)
	}
	return c.sqliteConn.QueryContext(ctx, query, args)
}

func (c countedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.counter.transactions.Add(1)
	return c.sqliteConn.BeginTx(ctx, opts)
}

// The read outside a transaction serves repeated submissions only. Every other
// submission reads the witnessed checkpoint once, in the transaction that decides.
func TestWitnessReadsPerSubmission(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	small := addTestOrg(t, log, private, logOrigin, "alpha")
	large := addTestOrg(t, log, private, logOrigin, "beta")
	var growth tlog.ConsistencyProof
	if err := log.View(t.Context(), func(r store.Reader) (err error) {
		growth, err = tlog.ProveConsistency(r, small.Head.Size, large.Head.Size)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "witness.sqlite")
	w := openTestWitness(t, path, signerForTest(t, "witness.example/one", "ed25519"), public)
	counter := &readCounter{sqlite: w.db.Driver(), path: path}
	if err := w.db.Close(); err != nil {
		t.Fatal(err)
	}
	w.db = sql.OpenDB(counter) // openTestWitness closes it.

	for _, step := range []struct {
		name                string
		signed              []byte
		from                int64
		hashes              []tlog.Hash
		age                 time.Duration
		status              int
		reads, transactions int64
	}{
		{"cold start", small.Signed, 0, nil, 0, http.StatusOK, 1, 1},
		{"repeated", small.Signed, 1, nil, 59 * time.Second, http.StatusOK, 1, 0},
		{"repeated after the reuse time", small.Signed, 1, nil, 2 * time.Minute, http.StatusOK, 2, 1},
		{"larger tree", large.Signed, 1, growth.Hashes, 2 * time.Minute, http.StatusOK, 1, 1},
		{"larger tree sent again", large.Signed, 1, growth.Hashes, 2 * time.Minute, http.StatusConflict, 1, 1},
		{"needless proof", large.Signed, 2, growth.Hashes, 2 * time.Minute, http.StatusUnprocessableEntity, 1, 1},
		{"older tree", small.Signed, 1, nil, 2 * time.Minute, http.StatusConflict, 2, 1},
	} {
		setWitnessClock(w, testTime.Add(step.age))
		counter.reads.Store(0)
		counter.transactions.Store(0)
		res := witnessPost(w.Handler(), step.signed, step.from, step.hashes...)
		if res.Code != step.status {
			t.Fatalf("%s: HTTP %d, want %d: %s", step.name, res.Code, step.status, res.Body)
		}
		if reads, transactions := counter.reads.Load(), counter.transactions.Load(); reads != step.reads || transactions != step.transactions {
			t.Errorf("%s: %d reads and %d transactions, want %d and %d", step.name, reads, transactions, step.reads, step.transactions)
		}
	}
}
