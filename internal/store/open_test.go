package store

import (
	"bytes"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func TestOpenRefusesOtherFiles(t *testing.T) {
	sqliteFile := func(statements string) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			db, err := openURI(path, url.Values{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.ExecContext(t.Context(), statements); err != nil {
				t.Fatal(err)
			}
		}
	}
	text := func(data string) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		make   func(*testing.T, string)
		mode   Mode
		want   error // nil: any error
		reason string
	}{
		{"missing file", nil, Existing, ErrNoDatabase, ""},
		{"empty file", text(""), Existing, ErrNotScopex, ""},
		{"text file", text(strings.Repeat("not a database\n", 100)), Existing, ErrNotScopex, ""},
		{"text file to create in", text(strings.Repeat("not a database\n", 100)), Create, ErrNotScopex, ""},
		{"another program's database", sqliteFile("CREATE TABLE notes(body TEXT); INSERT INTO notes VALUES ('mine')"), Existing, ErrNotScopex, ""},
		{"another program's database to create in", sqliteFile("CREATE TABLE notes(body TEXT)"), Create, ErrNotScopex, ""},
		{"another program's table of the same name", sqliteFile("CREATE TABLE scopex_schema(body TEXT)"), Existing, ErrNotScopex, ""},
		{"later schema version", sqliteFile("CREATE TABLE scopex_schema(id INTEGER, version INTEGER); INSERT INTO scopex_schema VALUES (1, 99)"),
			Existing, nil, "schema version 99"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file.sqlite")
			var before []byte
			if tc.make != nil {
				tc.make(t, path)
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
				before = readTest(t, path)
			}
			db, err := OpenSQLite(t.Context(), path, tc.mode)
			if err == nil {
				db.Close()
				t.Fatal("the file was opened")
			}
			if (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("unexpected error: %v", err)
			}
			if tc.make == nil {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Error("a database was created")
				}
			} else if !bytes.Equal(readTest(t, path), before) {
				t.Error("the file was changed")
			}
		})
	}
}

func readTest(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// An interrupted creation leaves an empty file, which Create must accept.
func TestCreateFillsAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.sqlite")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	openTest(t, path, Create)
	openTest(t, path, Existing)
}

// A log of version 1 can hold one domain twice. Reading leaves the file as it
// is, the first write upgrades it, and the first registration keeps the domain.
func TestUpgradeFromVersion1(t *testing.T) {
	f := newLogFixture(t)
	f.tamper(t, `DROP TABLE organisation_domains;
		DROP INDEX grants_by_issue;
		DROP INDEX grants_by_revocation;
		UPDATE scopex_schema SET version = 1`)
	if err := f.db.run(t.Context(), false, func(tx *transaction) error {
		index, err := tlog.Append(logAppender{tx}, sampleOrg("duplicate", "example.test"))
		if err != nil {
			return err
		}
		return tx.exec("INSERT INTO organisations(id, register_idx) VALUES ('duplicate', ?)", index)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}

	db := openTest(t, f.path, Existing)
	version := func() (version int) {
		if err := db.View(t.Context(), func(r Reader) (err error) {
			version, err = r.(*transaction).schema()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return version
	}
	if err := db.View(t.Context(), func(r Reader) error {
		if _, _, err := r.GrantStatus("test", f.digest(t, f.active)); err != nil {
			return err
		}
		all, err := r.OrgLeaves("test", 0, fixtureLeaves, 100)
		if err == nil && len(all) != fixtureLeaves {
			t.Errorf("found %d leaves of the organisation", len(all))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := version(); got != 1 {
		t.Fatalf("reading changed the schema version to %d", got)
	}
	register := func(id, domain string) error {
		return db.Update(t.Context(), func(w Writer) error {
			_, err := w.RegisterOrg(sampleOrg(id, domain), nil)
			return err
		})
	}
	if err := register("third", "example.test"); !errors.Is(err, ErrConflict) {
		t.Errorf("a held domain was registered again: %v", err)
	}
	if err := register("third", "third.test"); err != nil {
		t.Errorf("a free domain was refused: %v", err)
	}
	if got := version(); got != schemaVersion {
		t.Errorf("schema version %d after a write", got)
	}
	if err := db.View(t.Context(), func(r Reader) error {
		var holder string
		if err := r.(*transaction).row("SELECT org_id FROM organisation_domains WHERE domain = 'example.test'").Scan(&holder); err != nil {
			return err
		}
		if holder != "test" {
			t.Errorf("the domain went to %q", holder)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStorageErrorKeepsTheCode(t *testing.T) {
	db := openTest(t, filepath.Join(t.TempDir(), "full.sqlite"), Create)
	evidence := bytes.Repeat([]byte("secret"), 30_000)
	org := sampleOrg("test", "example.test")
	org.EvidenceDigest = canon.Sum(evidence)
	err := db.Update(t.Context(), func(w Writer) error {
		// The limit cannot go below the present size, so this leaves no free page.
		if err := w.(*transaction).exec("PRAGMA max_page_count = 1"); err != nil {
			return err
		}
		_, err := w.RegisterOrg(org, evidence)
		return err
	})
	var failure *Error
	if !errors.As(err, &failure) || !WriteFailure(err) || !strings.Contains(err.Error(), "SQLITE_FULL") {
		t.Fatalf("a full database was reported as %v", err)
	}
	for err, want := range map[error]bool{
		ErrConflict: false, ErrNotFound: false,
		&Error{Code: codeBusy}:           false,
		&Error{Code: codeReadOnly}:       true,
		&Error{Code: codeCorrupt}:        true,
		&Error{Code: codeNotADatabase}:   true,
		&Error{Code: codeIO | 3<<8}:      true, // SQLITE_IOERR_WRITE
		&Error{Code: codeConstraint}:     false,
		errors.New("some other failure"): false,
	} {
		if WriteFailure(err) != want {
			t.Errorf("%v: want write failure %t", err, want)
		}
	}
	if text := (&Error{Code: codeIO | 3<<8}).Error(); !strings.Contains(text, "778 (SQLITE_IOERR_WRITE)") {
		t.Errorf("extended code reported as %q", text)
	}
}

func TestLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.sqlite")
	release, err := Lease(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Lease(t.Context(), path); !errors.Is(err, ErrLeased) {
		if err == nil {
			second()
		}
		t.Fatalf("a second lease gave %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	release, err = Lease(t.Context(), path)
	if err != nil {
		t.Fatalf("a released lease could not be taken: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if _, err := Lease(t.Context(), filepath.Join(filepath.Dir(path), "missing", "log.sqlite")); !errors.Is(err, errLeaseFolder) {
		t.Errorf("missing folder: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path+".scopexd-lease", 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Lease(t.Context(), path); !errors.Is(err, errLeaseMode) {
		t.Errorf("lease file open to others: %v", err)
	}
}
