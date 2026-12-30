package server

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// changeLog writes to the database of a stopped server.
func (f *httpFixture) changeLog(change func(store.Writer) error) {
	f.t.Helper()
	db, err := store.OpenSQLite(f.t.Context(), f.config.Database, store.Existing)
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(f.t.Context(), change); err != nil {
		f.t.Fatal(err)
	}
}

func registerAnother(w store.Writer) error {
	_, err := w.RegisterOrg(tlog.Entry{Type: tlog.OrgRegister, OrgID: "another", Domains: []string{"another.example"},
		Method: tlog.DNS, Level: tlog.DomainControl, EvidenceDigest: canon.Sum([]byte("evidence"))}, nil)
	return err
}

// Each cause of a refused start has its own message, because an operator must not
// answer a changed log with another attempt or an older backup.
func TestRefusedStartNamesItsCause(t *testing.T) {
	for _, test := range []struct {
		name, want string
		prepare    func(*httpFixture)
		change     func(*Config)
	}{
		{name: "entry without a checkpoint", want: logsign.ErrHeadMismatch.Error(),
			prepare: func(f *httpFixture) { f.changeLog(registerAnother) }},
		{name: "another log key", want: logsign.ErrKeyMismatch.Error(),
			prepare: func(f *httpFixture) {
				key, _, err := tlog.GenerateKey(f.config.LogOrigin)
				if err != nil {
					f.t.Fatal(err)
				}
				if err := os.WriteFile(f.config.LogKeyFile, []byte(key), 0o600); err != nil {
					f.t.Fatal(err)
				}
			}},
		{name: "head from the future", want: logsign.ErrClockBehind.Error(),
			prepare: func(f *httpFixture) {
				key, err := os.ReadFile(f.config.LogKeyFile)
				if err != nil {
					f.t.Fatal(err)
				}
				signer, err := logsign.New(f.config.LogOrigin, string(key))
				if err != nil {
					f.t.Fatal(err)
				}
				f.changeLog(func(w store.Writer) error {
					_, err := signer.Append(w, time.Now().Add(24*time.Hour), registerAnother)
					return err
				})
			}},
		{name: "missing database", want: store.ErrNoDatabase.Error(),
			change: func(c *Config) { c.Database += ".elsewhere" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newServer(t, nil, Options{})
			f.login("alice")
			f.stop()
			if test.prepare != nil {
				test.prepare(f)
			}
			change := test.change
			if change == nil {
				change = func(*Config) {}
			}
			if err := f.startWith(change); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want %q", err, test.want)
			}
			// A wrong path must not get a new database, or a second log.
			if _, err := os.Stat(f.config.Database + ".elsewhere"); !os.IsNotExist(err) {
				t.Fatal("the refused start left a database behind")
			}
		})
	}

	f := newServer(t, nil, Options{})
	f.stop()
	late, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if app, err := New(late, f.config, f.opts); err == nil {
		app.Close()
		t.Fatal("started after the time limit")
	} else if !strings.Contains(err.Error(), "time limit") {
		t.Fatalf("the time limit is not named: %v", err)
	}
}
