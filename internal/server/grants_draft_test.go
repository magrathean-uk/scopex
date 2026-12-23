package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/grant"
)

type openDrafts struct {
	Drafts []testerDraft `json:"drafts"`
}

func (f *httpFixture) openDrafts(tester testerHeader) []testerDraft {
	f.t.Helper()
	return decodeValue[openDrafts](f.t, expect(f.t, f.tester(tester, http.MethodGet, "/v1/tester/drafts", nil), http.StatusOK)).Drafts
}

func TestRepeatedDraftRequest(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	private := generateSigner(t)
	key := f.addSigner(alice, private, "")
	tester, _ := f.signup("repeats")
	second, _ := f.signup("second tester")
	f.invite(alice, tester)
	f.invite(alice, second)
	input := draftData(t, alice.org, "")
	input.RequestKey = "job-1"
	send := func(as testerHeader, input draftRequest, status int) []byte {
		t.Helper()
		return expect(t, f.tester(as, http.MethodPost, "/v1/tester/drafts", input), status)
	}
	first := send(tester, input, http.StatusCreated)
	if !bytes.Equal(send(tester, input, http.StatusOK), first) {
		t.Fatal("the repeated request gave another draft")
	}
	changed := input
	changed.Notes = "other notes"
	expectCode(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", changed), http.StatusConflict, "request_key_reused")
	id := decodeValue[grant.Grant](t, first).GrantID
	if got := f.openDrafts(tester); len(got) != 1 || got[0].ID != id || got[0].OrgID != alice.org || got[0].RequestKey != "job-1" ||
		got[0].Signers != 1 || got[0].ExpiresAt == "" {
		t.Fatalf("unexpected list %+v", got)
	}

	// The key belongs to its creator alone.
	send(second, input, http.StatusCreated)
	byOrg := draftData(t, "", tester.TesterID)
	byOrg.RequestKey = "job-1"
	expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", byOrg), http.StatusCreated)
	orgDraft := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", byOrg), http.StatusOK)
	if len(f.openDrafts(tester)) != 1 {
		t.Fatal("the list holds a draft of the organisation")
	}

	// A tester withdraws only what the tester made.
	path := "/v1/tester/drafts/"
	expect(t, f.tester(tester, http.MethodDelete, path+decodeValue[grant.Grant](t, orgDraft).GrantID, nil), http.StatusForbidden)
	expect(t, f.tester(second, http.MethodDelete, path+id, nil), http.StatusNotFound)
	expect(t, f.tester(tester, http.MethodDelete, path+id, nil), http.StatusNoContent)
	expect(t, f.org(alice, http.MethodGet, "/v1/grants/"+id, nil), http.StatusNotFound)
	if len(f.openDrafts(tester)) != 0 ||
		f.count(`SELECT count(*) FROM server_audit WHERE action='grant.draft.withdraw' AND resource=? AND org=?`, id, alice.org) != 1 {
		t.Fatal("the draft was not withdrawn")
	}

	// An expired draft gives its key free. An issued one keeps it.
	send(tester, input, http.StatusCreated)
	f.exec(`UPDATE server_drafts SET created=created-?`, int64((draftLifetime + time.Hour).Seconds()))
	fresh := send(tester, input, http.StatusCreated)
	id = decodeValue[grant.Grant](t, fresh).GrantID
	expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts/"+id+"/sign", signedGrant(t, private, key.KeyID, fresh)), http.StatusOK)
	if !bytes.Equal(send(tester, input, http.StatusOK), fresh) {
		t.Fatal("the request made a second grant")
	}
	expect(t, f.tester(tester, http.MethodDelete, path+id, nil), http.StatusConflict)
	if len(f.openDrafts(tester)) != 0 {
		t.Fatal("an issued grant is listed as an open draft")
	}
}

func TestRefusedDraftNamesTheField(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice := f.login("alice")
	f.addSigner(alice, generateSigner(t), "")
	tester, _ := f.signup("field errors")
	secret := "10.0.0.0/7"
	for name, test := range map[string]struct {
		change        func(*draftRequest)
		field, reason string
		index         int
	}{
		"wide range": {func(d *draftRequest) {
			d.Targets = append(d.Targets, grant.Target{Selector: grant.Selector{Type: grant.CIDR, CIDR: secret}})
		}, "targets", "cidr_too_wide", 1},
		"no contact":       {func(d *draftRequest) { d.Contact = "" }, "contact", "required", -1},
		"reversed window":  {func(d *draftRequest) { d.NotAfter = d.NotBefore }, "not_after", "invalid_window", -1},
		"no tester":        {func(d *draftRequest) { d.TesterID = "" }, "tester_id", "required", -1},
		"own organisation": {func(d *draftRequest) { d.OrgID = alice.org }, "org_id", "not_allowed", -1},
		"request key":      {func(d *draftRequest) { d.RequestKey = strings.Repeat("a", 65) }, "request_key", "invalid_identifier", -1},
	} {
		t.Run(name, func(t *testing.T) {
			input := draftData(t, "", tester.TesterID)
			test.change(&input)
			body := expect(t, f.org(alice, http.MethodPost, "/v1/org/drafts", input), http.StatusBadRequest)
			got := decodeValue[struct {
				Error     string `json:"error"`
				RequestID string `json:"request_id"`
				Field     string `json:"field"`
				Index     int    `json:"index"`
				Reason    string `json:"reason"`
			}](t, body)
			if got.Error != "invalid_draft" || got.RequestID == "" || got.Field != test.field || got.Index != test.index || got.Reason != test.reason {
				t.Fatalf("unexpected answer %+v", got)
			}
			if strings.Contains(string(body), secret) || strings.Contains(f.logs.String(), secret) {
				t.Fatal("the submitted value came back or reached the log")
			}
		})
	}
}

// An organisation that knows a tester ID must not use up the drafts that the
// tester can have, or those that other organisations can make for the tester.
func TestOrganisationCannotUseUpATestersDrafts(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, other := f.login("alice"), f.login("other")
	f.addSigner(alice, generateSigner(t), "")
	tester, _ := f.signup("shared tester")
	second, _ := f.signup("another tester")
	f.invite(alice, tester)
	id, _ := f.orgDraft(alice, tester)
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO server_drafts(id,org,tester,creator,canonical,signers,expires,expires_at,created)
		SELECT 'copy-'||n.i,d.org,d.tester,'colleague',d.canonical,d.signers,d.expires,d.expires_at,d.created
		FROM server_drafts AS d, n WHERE d.id=?`, maxDraftsPerTesterByOrg-1, id)
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)),
		http.StatusTooManyRequests, "quota_exceeded")
	f.orgDraft(alice, second)
	f.addSigner(other, generateSigner(t), "")
	f.orgDraft(other, tester)
	f.draftAs(tester, alice.org)
}

// One member must not stop the drafts of colleagues, and the drafts of members
// must not stop those of testers.
func TestMemberCannotUseUpTheDraftsOfOthers(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, member := f.login("alice"), f.login("member")
	f.addSigner(alice, generateSigner(t), "")
	unknown, _ := f.signup("nobody allowed me")
	expectCode(t, f.org(member, http.MethodPost, "/v1/org/drafts", draftData(t, "", unknown.TesterID)),
		http.StatusForbidden, "signer_key_required")
	f.orgDraft(alice, unknown)

	tester, _ := f.signup("allowed tester")
	f.invite(alice, tester)
	id, _ := f.orgDraft(member, tester)
	copies := func(creator string, n int) {
		f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
			INSERT INTO server_drafts(id,org,tester,creator,canonical,signers,expires,expires_at,created)
			SELECT 'copy-'||?2||n.i,d.org,d.tester,CASE ?2 WHEN '' THEN d.creator ELSE ?2 END,d.canonical,d.signers,d.expires,d.expires_at,d.created
			FROM server_drafts AS d, n WHERE d.id=?3`, n, creator, id)
	}
	copies("", maxDraftsPerMember-1)
	expectCode(t, f.org(member, http.MethodPost, "/v1/org/drafts", draftData(t, "", tester.TesterID)),
		http.StatusTooManyRequests, "quota_exceeded")
	f.orgDraft(alice, tester)

	copies("colleague", maxDraftsPerOrg-maxDraftsPerMember)
	expectCode(t, f.org(alice, http.MethodPost, "/v1/org/drafts", draftData(t, "", unknown.TesterID)),
		http.StatusTooManyRequests, "quota_exceeded")
	f.draftAs(tester, alice.org)
}
