package server

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func expectDailyLimit(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	expectCode(t, w, http.StatusTooManyRequests, "quota_exceeded")
	seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if day := int(dailyWindow / time.Second); err != nil || seconds > day || seconds < day-600 {
		t.Fatalf("Retry-After is %q right after the counted change", w.Header().Get("Retry-After"))
	}
}

// The daily number of grants keeps the public log from growing without limit.
// It must never stop a revocation.
func TestDailyNumberOfGrants(t *testing.T) {
	f := newServer(t, func(c *Config) { c.GrantsPerOrgDay = 1 }, Options{})
	x := issueOne(t, f)
	id, raw := f.orgDraft(x.org, x.tester)
	path := "/v1/org/drafts/" + id + "/sign"
	size := f.head().Size
	expectDailyLimit(t, f.org(x.org, http.MethodPost, path, signedGrant(t, x.private, x.key.KeyID, raw)))
	if f.head().Size != size {
		t.Fatal("the refused grant is in the log")
	}
	request, _ := f.revocation(x.org, x.private, x.key.KeyID, x.grant.GrantID)
	expect(t, f.org(x.org, http.MethodPost, "/v1/org/grants/"+x.grant.GrantID+"/revoke", request), http.StatusOK)

	other := f.login("other")
	private := generateSigner(t)
	key := f.addSigner(other, private, "")
	id, raw = f.orgDraft(other, x.tester)
	expect(t, f.org(other, http.MethodPost, "/v1/org/drafts/"+id+"/sign", signedGrant(t, private, key.KeyID, raw)), http.StatusOK)

	limit := func() error {
		return f.app.dailyLimit(t.Context(), 1, `SELECT issue_idx FROM grants WHERE org_id=? ORDER BY issue_idx DESC`, x.org.org)
	}
	if err := limit(); !errors.Is(err, errQuota) {
		t.Fatal(err)
	}
	f.setClock(time.Now().UTC().Add(dailyWindow + time.Minute))
	if err := limit(); err != nil {
		t.Fatalf("the limit goes on after a day: %v", err)
	}
}

func TestDailyNumberOfOrganisations(t *testing.T) {
	f := newServer(t, func(c *Config) { c.OrganisationsPerDay = 1 }, Options{})
	f.signInAs("alice")
	size := f.head().Size
	cookie, held := f.holdRegistration("other")
	expectDailyLimit(t, f.confirmRegistration(cookie, held.CSRF))
	if f.head().Size != size {
		t.Fatal("the refused organisation is in the log")
	}
	f.signInAs("amir") // The organisation exists.
	f.setClock(time.Now().UTC().Add(dailyWindow + time.Minute))
	cookie, held = f.holdRegistration("other")
	expect(t, f.confirmRegistration(cookie, held.CSRF), http.StatusNoContent)
}

func TestSweepsFromRequestsAreRare(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	tester, _ := f.signup("sweeps")
	old, _ := f.orgDraft(alice, tester)
	f.exec(`UPDATE server_drafts SET created=created-?`, int64((draftLifetime + time.Hour).Seconds()))
	f.orgDraft(alice, tester)
	stored := func() int { return f.count(`SELECT count(*) FROM server_drafts WHERE id=?`, old) }
	if stored() != 1 {
		t.Fatal("two requests within a minute swept twice")
	}
	f.setClock(time.Now().UTC().Add(2 * sweepInterval))
	f.orgDraft(alice, tester)
	if stored() != 0 {
		t.Fatal("the expired draft is still there")
	}
}

func TestSweepKeepsToTheRetention(t *testing.T) {
	const old = `SELECT count(*) FROM server_audit WHERE at<'2021'`
	for name, days := range map[string]int{"for ever": 0, "30 days": 30} {
		t.Run(name, func(t *testing.T) {
			f := newServer(t, func(c *Config) { c.AuditRetentionDays = days }, Options{})
			f.login("alice")
			f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
				INSERT INTO server_audit(seq,at,request_id,org,actor,action,resource)
				SELECT -i,'2020-01-01T00:00:00Z','','','','','' FROM n`, 2*auditBatch+1)
			recent := f.count(`SELECT count(*) FROM server_audit`) - f.count(old)
			if err := f.app.sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := 0
			if days == 0 {
				want = 2*auditBatch + 1
			}
			if got := f.count(old); got != want || f.count(`SELECT count(*) FROM server_audit`)-got != recent || recent == 0 {
				t.Fatalf("%d old records are left, want %d", got, want)
			}
		})
	}
}

// auditAt writes audit records at these times and names each one after its time.
func auditAt(t *testing.T, f *httpFixture, times ...time.Time) {
	t.Helper()
	for _, at := range times {
		f.setClock(at)
		if err := f.app.audit(t.Context(), f.app.state, actor{}, "test", at.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
}

// around returns times at, just before and just after a boundary, with none to
// nine decimals.
func around(boundary time.Time) []time.Time {
	var times []time.Time
	for _, d := range []time.Duration{-time.Second, -500 * time.Millisecond, -time.Microsecond, -1, 0,
		1, time.Microsecond, 120 * time.Millisecond, 125 * time.Millisecond, 500 * time.Millisecond, time.Second} {
		times = append(times, boundary.Add(d))
	}
	return times
}

func TestRetentionEndsAtTheExactTime(t *testing.T) {
	midnight := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	for _, fraction := range []time.Duration{0, 120 * time.Millisecond, 123456789} {
		cutoff := midnight.Add(fraction)
		t.Run(cutoff.Format(time.RFC3339Nano), func(t *testing.T) {
			f := newServer(t, func(c *Config) { c.AuditRetentionDays = 30 }, Options{})
			times := around(cutoff)
			auditAt(t, f, times...)
			f.setClock(cutoff.AddDate(0, 0, 30))
			if err := f.app.sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, at := range times {
				want := 1
				if at.Before(cutoff) {
					want = 0
				}
				name := at.Format(time.RFC3339Nano)
				if got := f.count(`SELECT count(*) FROM server_audit WHERE resource=?`, name); got != want {
					t.Errorf("%d records of %s are left, want %d", got, name, want)
				}
			}
		})
	}
}

// The export in docs/API.md, run once a day, has every record exactly once.
func TestDocumentedExportCoversEachDayOnce(t *testing.T) {
	document, err := os.ReadFile("../../docs/API.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(document), `sqlite3 -readonly -csv scopexd.sqlite "`)
	query, _, found := strings.Cut(rest, `"`)
	if !found || !strings.Contains(query, "'now'") {
		t.Fatal("docs/API.md has no export of the audit trail")
	}

	f := newServer(t, nil, Options{})
	first := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	want := map[string]string{}
	for day := range 3 {
		times := around(first.AddDate(0, 0, day))
		auditAt(t, f, times...)
		for _, at := range times {
			want[at.Format(time.RFC3339Nano)] = at.Format(time.DateOnly)
		}
	}
	got := map[string]string{}
	for day := range 4 { // The first day is the one before the first boundary.
		exported := first.AddDate(0, 0, day-1).Format(time.DateOnly)
		// Any time of the next day gives the same export.
		now := first.AddDate(0, 0, day).Add(time.Duration(day) * 7 * time.Hour).Format(time.DateTime)
		rows, err := f.app.state.QueryContext(t.Context(), `SELECT resource FROM (`+strings.ReplaceAll(query, "'now'", "'"+now+"'")+`)`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			if other, twice := got[name]; twice {
				t.Errorf("%s is in the exports of %s and %s", name, other, exported)
			}
			got[name] = exported
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	for name, day := range want {
		if got[name] != day {
			t.Errorf("%s is in the export of %q, want %s", name, got[name], day)
		}
	}
}

func TestIdleTesterAccountsAreDeleted(t *testing.T) {
	f := newServer(t, nil, Options{})
	x := issueOne(t, f)
	idle, _ := f.signup("nobody's account")
	allowed, _ := f.signup("allowed account")
	f.invite(x.org, allowed)
	exists := func(tester testerHeader) bool {
		return f.count(`SELECT count(*) FROM server_testers WHERE id=?`, tester.TesterID) == 1
	}
	start := time.Now().UTC()
	for _, step := range []struct {
		after time.Duration
		want  bool
	}{
		{0, true},
		{testerTokenTTL + time.Hour, true}, // the token ended
		{testerTokenTTL + idleTesterLife, true},
		{testerTokenTTL + idleTesterLife + 2*time.Hour, false},
	} {
		f.setClock(start.Add(step.after))
		if err := f.app.sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
		if exists(idle) != step.want {
			t.Fatalf("after %s: account present %t, want %t", step.after, !step.want, step.want)
		}
	}
	if !exists(allowed) || !exists(x.tester) {
		t.Fatal("an account with a grant or an allow-list entry was deleted")
	}
	if f.count(`SELECT count(*) FROM server_audit WHERE action='tester.expire' AND resource=?`, idle.TesterID) != 1 {
		t.Fatal("the deletion left no audit record")
	}
}

// What an account gets and loses again between two sweeps still starts its 90
// days anew, though no sweep ever sees it.
func TestActivityBetweenSweepsRestartsTheIdlePeriod(t *testing.T) {
	f := newServer(t, nil, Options{})
	// The identity provider keeps the real time, so the members act now and the
	// accounts have been idle since a while ago.
	now := time.Now().UTC()
	start := now.Add(-60 * 24 * time.Hour)
	endToken := func(tester testerHeader) {
		t.Helper()
		expect(t, f.tester(tester, http.MethodDelete, "/v1/tester/tokens/"+tester.ID, nil), http.StatusNoContent)
	}
	sweepAt := func(at time.Time) {
		t.Helper()
		f.setClock(at)
		if err := f.app.sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	f.setClock(start)
	untouched, _ := f.signup("untouched")
	signedIn, signedInKey := f.signup("signs in")
	drafted, _ := f.signup("gets a draft")
	allowed, allowedKey := f.signup("is allowed")
	active := []testerHeader{signedIn, drafted, allowed}
	for _, tester := range append(active, untouched) {
		endToken(tester)
	}
	sweepAt(start)
	sweepAt(now.Add(-30 * time.Minute))
	for _, tester := range append(active, untouched) {
		if f.count(`SELECT count(*) FROM server_idle_testers WHERE tester=?`, tester.TesterID) != 1 {
			t.Fatal("an account without a token is not idle")
		}
	}

	f.setClock(now)
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	again := f.signUpWith("signs in", signedInKey)
	if again.TesterID != signedIn.TesterID {
		t.Fatal("the sign-in made another account")
	}
	endToken(again)
	id, _ := f.orgDraft(alice, drafted)
	expect(t, f.org(alice, http.MethodDelete, "/v1/org/drafts/"+id, nil), http.StatusNoContent)
	fingerprint, err := testerFingerprint(allowedKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.org(alice, http.MethodPost, "/v1/org/testers", map[string][]byte{"fingerprint": fingerprint[:]}), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodDelete, "/v1/org/testers/"+encodeURL(fingerprint[:]), nil), http.StatusNoContent)

	next := now.Add(30 * time.Minute)
	for _, step := range []struct {
		at                time.Time
		untouched, active int
	}{
		{next, 1, 1},
		{start.Add(idleTesterLife - time.Second), 1, 1},
		{start.Add(idleTesterLife), 0, 1},
		{now.Add(idleTesterLife), 0, 1},
		{next.Add(idleTesterLife - time.Second), 0, 1},
		{next.Add(idleTesterLife), 0, 0},
	} {
		sweepAt(step.at)
		stored := func(tester testerHeader) int {
			return f.count(`SELECT count(*) FROM server_testers WHERE id=?`, tester.TesterID)
		}
		if got := stored(untouched); got != step.untouched {
			t.Errorf("%s after the start: %d untouched accounts, want %d", step.at.Sub(start), got, step.untouched)
		}
		for i, name := range []string{"token", "draft", "place on the allow-list"} {
			if got := stored(active[i]); got != step.active {
				t.Errorf("%s after the start: %d accounts that had a %s between sweeps, want %d", step.at.Sub(start), got, name, step.active)
			}
		}
	}
}

func TestDailyNumberOfTokenChanges(t *testing.T) {
	f := newServer(t, nil, Options{})
	start := time.Date(2026, 5, 4, 18, 0, 0, 0, time.UTC)
	f.setClock(start)
	change := func(tester string) error {
		return transact(t.Context(), f.app.state, func(tx *sql.Tx) error { return f.app.countTokenChange(t.Context(), tx, tester) })
	}
	for range tokenChangesPerDay {
		if err := change("a"); err != nil {
			t.Fatal(err)
		}
	}
	limit, ok := errors.AsType[dailyLimitError](change("a"))
	if !ok || limit.wait != 6*time.Hour {
		t.Fatalf("one change too many: %v, %t", limit.wait, ok)
	}
	if err := change("b"); err != nil {
		t.Fatalf("another account: %v", err)
	}
	f.setClock(start.Add(limit.wait))
	if err := change("a"); err != nil {
		t.Fatalf("the next day: %v", err)
	}
}

func TestLowDiskSpaceIsReported(t *testing.T) {
	if _, err := freeBytes(t.TempDir()); errors.Is(err, errors.ErrUnsupported) {
		t.Skip("the free space is not read on this system")
	}
	f := newServer(t, nil, Options{})
	if got := f.app.storageWarnings(); got != nil {
		t.Fatalf("warnings without a limit: %v", got)
	}
	f.stop()
	if err := f.startWith(func(cfg *Config) { cfg.MinFreeBytes = 1 << 50 }); err != nil {
		t.Fatal(err)
	}
	if got := f.app.storageWarnings(); !slices.Equal(got, []string{lowDiskSpaceWarning}) {
		t.Fatalf("unexpected warnings %v", got)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	f.app.maintain(ended) // The first check does not wait for the timer.
	if logs := f.logs.String(); !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, `"free_bytes":`) {
		t.Fatal("the log says nothing about the disk")
	}
}

// The tables of a build without a version number get the new columns, and the
// audit trail tells who made each draft.
func TestTablesWithoutAVersionAreMigrated(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	tester, _ := f.signup("migrated")
	f.invite(alice, tester)
	byTester := f.draftAs(tester, alice.org)
	byOrg, _ := f.orgDraft(alice, tester)
	for _, statement := range []string{
		`DROP TABLE server_schema`, `DROP INDEX server_drafts_by_request`,
		`ALTER TABLE server_drafts DROP COLUMN creator`, `ALTER TABLE server_drafts DROP COLUMN request_key`,
		`ALTER TABLE server_drafts DROP COLUMN request_digest`,
	} {
		f.exec(statement)
	}
	f.stop()
	if err := f.startWith(func(*Config) {}); err != nil {
		t.Fatal(err)
	}
	if got := f.openDrafts(tester); len(got) != 1 || got[0].ID != byTester {
		t.Fatalf("unexpected drafts of the tester %+v", got)
	}
	if f.count(`SELECT count(*) FROM server_drafts AS d JOIN server_members AS m ON m.principal=d.creator WHERE d.id=?`, byOrg) != 1 ||
		f.count(`SELECT version FROM server_schema`) != serverSchemaVersion {
		t.Fatal("the tables were not brought up to date")
	}

	f.exec(`UPDATE server_schema SET version=version+1`)
	f.stop()
	if err := f.startWith(func(*Config) {}); !errors.Is(err, errNewerState) {
		t.Fatalf("tables of a later version: %v", err)
	}
}
