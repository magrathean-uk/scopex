package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

type failingCheckpointStore struct{ store.Store }

func (s failingCheckpointStore) Update(ctx context.Context, fn func(store.Writer) error) error {
	return s.Store.Update(ctx, func(w store.Writer) error { return fn(failingCheckpoint{w}) })
}

type failingCheckpoint struct{ store.Writer }

func (failingCheckpoint) SaveCheckpoint([]byte, tlog.Extras) error {
	return errors.New("test checkpoint failure containing private details")
}

func TestCheckpointFailureRollsBackAndRestarts(t *testing.T) {
	f := newServer(t, nil, Options{})
	if second, err := New(t.Context(), f.config, f.opts); err == nil {
		second.Close()
		t.Fatal("multiple scopexd instances acquired the same database lease")
	}
	alice := f.login("alice")
	private := generateSigner(t)
	key := f.addSigner(alice, private, "")
	tester, _ := f.signup("persistent tester")
	f.invite(alice, tester)
	raw := expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draftData(t, alice.org, "")), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	path := "/v1/org/drafts/" + g.GrantID + "/sign"
	checkpoint := f.head()
	base := f.app.log
	f.app.log = failingCheckpointStore{base}
	body := expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, private, key.KeyID, raw)), http.StatusInternalServerError)
	if strings.Contains(string(body), "private details") || strings.Contains(f.logs.String(), "private details") {
		t.Fatal("storage failure disclosed internals")
	}
	if f.head().Checkpoint != checkpoint.Checkpoint {
		t.Fatal("checkpoint advanced after failed transaction")
	}
	expect(t, f.tester(tester, http.MethodGet, "/v1/grants/"+g.GrantID+"/bundle", nil), http.StatusNotFound)
	f.app.log = base
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, private, key.KeyID, raw)), http.StatusOK)
	if _, err := f.app.state.ExecContext(t.Context(), "UPDATE server_drafts SET published=0 WHERE id=?", g.GrantID); err != nil {
		t.Fatal(err)
	}
	app := f.app
	f.app = nil
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(t.Context(), f.config, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	f.app = restarted
	// Sessions are persisted (hashed) and survive the restart.
	expect(t, f.org(alice, http.MethodGet, "/v1/session", nil), http.StatusOK)
	expect(t, f.tester(tester, http.MethodGet, "/v1/grants/"+g.GrantID+"/bundle", nil), http.StatusOK)
	var published int
	if err := f.app.state.QueryRowContext(t.Context(), "SELECT published FROM server_drafts WHERE id=?", g.GrantID).Scan(&published); err != nil || published != 1 {
		t.Fatal("failed to reconcile issued draft on restart")
	}
}

func TestRevokedApprovalRequiresReplacement(t *testing.T) {
	f := newServer(t, nil, Options{})
	alice, amir, member := f.login("alice"), f.login("amir"), f.login("member")
	a, b, c := generateSigner(t), generateSigner(t), generateSigner(t)
	aKey, bKey, cKey := f.addSigner(alice, a, ""), f.addSigner(amir, b, ""), f.addSigner(member, c, "")
	expect(t, f.org(alice, http.MethodPut, "/v1/org/policy", map[string]int{"minimum_signers": 2}), http.StatusNoContent)
	tester, _ := f.signup("replacement approval tester")
	f.invite(alice, tester)
	raw := expect(t, f.tester(tester, http.MethodPost, "/v1/tester/drafts", draftData(t, alice.org, "")), http.StatusCreated)
	g := decodeValue[grant.Grant](t, raw)
	path := "/v1/org/drafts/" + g.GrantID + "/sign"
	expect(t, f.org(alice, http.MethodPost, path, signedGrant(t, a, aKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(alice, http.MethodPost, "/v1/org/keys/"+aKey.KeyID+"/revoke", nil), http.StatusNoContent)
	expect(t, f.org(amir, http.MethodPost, path, signedGrant(t, b, bKey.KeyID, raw)), http.StatusAccepted)
	expect(t, f.org(member, http.MethodPost, path, signedGrant(t, c, cKey.KeyID, raw)), http.StatusOK)
}
