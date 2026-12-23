package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (f *httpFixture) stop() {
	f.t.Helper()
	app := f.app
	f.app = nil
	if err := app.Close(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *httpFixture) startWith(change func(*Config)) error {
	cfg := f.config
	change(&cfg)
	app, err := New(f.t.Context(), cfg, f.opts)
	if err == nil {
		f.app = app
	}
	return err
}

// Yesterday's copy of the database lacks what was published since: a log that
// went on from there would sign a second history.
func TestOlderDatabaseIsRefused(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.stop()
	backup, err := os.ReadFile(f.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	f.addSigner(alice, generateSigner(t), "")
	f.stop()
	if err := os.WriteFile(f.config.Database, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"restored copy":              func(*Config) {},
		"restored copy and init-log": func(c *Config) { c.InitLog = true },
	} {
		if err := f.startWith(change); err == nil || !strings.Contains(err.Error(), logsign.ErrRolledBack.Error()) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := os.Remove(f.config.Database); err != nil {
		t.Fatal(err)
	}
	if err := f.startWith(func(c *Config) { c.InitLog = true }); err == nil || !strings.Contains(err.Error(), logsign.ErrRolledBack.Error()) {
		t.Fatalf("lost database and init-log: %v", err)
	}
	if _, err := os.Stat(f.config.Database); !os.IsNotExist(err) {
		t.Fatal("the refused start left an empty database behind")
	}
}

func TestNewLogNeedsAnExplicitStart(t *testing.T) {
	f := newServer(t, nil, Options{})
	elsewhere := filepath.Join(t.TempDir(), "other.sqlite")
	if err := f.startWith(func(c *Config) { c.Database = elsewhere }); err == nil {
		t.Fatal("a wrong path started a second log")
	}
	if _, err := os.Stat(elsewhere); !os.IsNotExist(err) {
		t.Fatal("the refused start left a database behind")
	}
}

// An entry that somebody wrote into the database must not be signed together
// with the next genuine one.
func TestForeignEntryIsNotSigned(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	before := f.head()
	other, err := store.OpenSQLite(t.Context(), f.config.Database, store.Existing)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Update(t.Context(), func(w store.Writer) error {
		_, err := w.RegisterOrg(tlog.Entry{Type: tlog.OrgRegister, OrgID: "intruder", Domains: []string{"victim.example"},
			Method: tlog.DNS, Level: tlog.DomainControl, EvidenceDigest: canon.Sum([]byte("invented"))}, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, f.call(http.MethodGet, "/readyz", nil, nil, nil), http.StatusServiceUnavailable)
	if w := f.enrol(alice, generateSigner(t), ""); w.Code < 500 {
		t.Fatalf("a write after the foreign entry: HTTP %d", w.Code)
	}
	if after := f.head(); after.Checkpoint != before.Checkpoint {
		t.Fatal("the foreign entry was signed")
	}
}
