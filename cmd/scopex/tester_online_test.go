package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/sig"
)

// fakeScopexd answers the routes of a tester from the log of a workspace.
type fakeScopexd struct {
	workspace
	url         string
	token, code string
	origin      string                    // the public origin it claims
	change      func(*grant.Grant)        // applied to a draft before it is stored
	drafts      map[string][]byte         // by request key
	calls       []string                  // method and path of each request
	refuse      map[string]map[string]any // error answers by path
	state       map[string]any
	bundle      []byte
}

func newFakeScopexd(t *testing.T) *fakeScopexd {
	w := newWorkspace(t)
	s := &fakeScopexd{workspace: w, token: authz.Token(), code: authz.Token(), drafts: map[string][]byte{},
		refuse: map[string]map[string]any{}, bundle: w.read("bundle.json")}
	nonce := canon.Sum([]byte("a nonce"))
	tester := w.publicKey("tester.pub")
	answer := func(rw http.ResponseWriter, status int, value any) {
		wire, err := canon.Marshal(value)
		if err != nil {
			t.Error(err)
		}
		rw.WriteHeader(status)
		rw.Write(wire)
	}
	read := func(r *http.Request, dst any) bool {
		var body bytes.Buffer
		if _, err := body.ReadFrom(r.Body); err != nil {
			t.Error(err)
			return false
		}
		if err := canon.Decode(body.Bytes(), dst); err != nil {
			t.Errorf("%s: unexpected body %s", r.URL.Path, body.Bytes())
			return false
		}
		return true
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/revocation-status", statusServer(w).Config.Handler)
	mux.HandleFunc("GET /v1/testers/nonce", func(rw http.ResponseWriter, _ *http.Request) {
		answer(rw, 200, map[string]any{"nonce": nonce[:], "origin": s.origin, "expires_at": time.Now().UTC()})
	})
	mux.HandleFunc("POST /v1/testers", func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Name      string `json:"name"`
			PublicKey []byte `json:"public_key"`
			Nonce     []byte `json:"nonce"`
			Signature []byte `json:"signature"`
		}
		if !read(r, &body) || body.Name != "Example Tester" || !bytes.Equal(body.PublicKey, tester) || !bytes.Equal(body.Nonce, nonce[:]) ||
			!sig.VerifyEd25519(tester, sig.SignUpMessage(s.url, nonce[:], tester), body.Signature) {
			t.Errorf("sign-up body %+v", body)
		}
		answer(rw, 201, map[string]any{"tester_id": "tester-1", "token_id": "token-1", "token": s.token,
			"expires_at": time.Now().Add(time.Hour).UTC()})
	})
	mux.HandleFunc("POST /v1/tester/invitations", func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"invitation_code"`
		}
		if read(r, &body) && body.Code != s.code {
			answer(rw, 404, map[string]string{"error": "not_found"})
			return
		}
		answer(rw, 200, map[string]string{"org_id": "demo"})
	})
	mux.HandleFunc("POST /v1/tester/drafts", func(rw http.ResponseWriter, r *http.Request) {
		var body draftBody
		if !read(r, &body) {
			return
		}
		if stored := s.drafts[body.RequestKey]; stored != nil {
			rw.Write(stored)
			return
		}
		g, err := grant.New(grant.Grant{LogOrigin: testOrigin, OrgID: body.OrgID, OrgDomains: []string{"example.test"},
			Tester: grant.Tester{Name: "Example Tester", PublicKey: tester}, Targets: body.Targets, Exclusions: body.Exclusions,
			NotBefore: body.NotBefore, NotAfter: body.NotAfter, Activities: body.Activities, Constraints: body.Constraints,
			Contact: body.Contact, Notes: body.Notes}, time.Now().UTC())
		if err != nil {
			t.Errorf("the server would refuse the draft: %v", err)
			return
		}
		if s.change != nil {
			s.change(&g)
		}
		stored, err := g.Canonical()
		if err != nil {
			t.Error(err)
		}
		s.drafts[body.RequestKey] = stored
		rw.WriteHeader(201)
		rw.Write(stored)
	})
	mux.HandleFunc("GET /v1/grants/{grant}/state", func(rw http.ResponseWriter, _ *http.Request) { answer(rw, 200, s.state) })
	mux.HandleFunc("GET /v1/grants/{grant}/bundle", func(rw http.ResponseWriter, _ *http.Request) { rw.Write(s.bundle) })
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.calls = append(s.calls, r.Method+" "+r.URL.Path)
		public := strings.HasPrefix(r.URL.Path, "/v1/testers") || r.URL.Path == "/v1/revocation-status"
		if got := r.Header.Get("Authorization"); (public && got != "") || (!public && got != "Bearer "+s.token) {
			t.Errorf("%s: wrong Authorization header", r.URL.Path)
		}
		if refusal := s.refuse[r.URL.Path]; refusal != nil {
			answer(rw, 400, refusal)
			return
		}
		mux.ServeHTTP(rw, r)
	}))
	t.Cleanup(server.Close)
	s.url, s.origin = server.URL, server.URL
	w.write("token", s.token+"\n")
	return s
}

// tester runs a tester command with the token file and the given input.
func (s *fakeScopexd) tester(want int, input, verb string, args ...string) (stdout, stderr string) {
	s.t.Helper()
	var out, errOut bytes.Buffer
	c := command{in: strings.NewReader(input), out: &out, err: &errOut}
	full := append([]string{"tester", verb, "-server", s.url, "-token-file", s.path("token")}, args...)
	code := c.run(s.t.Context(), full)
	stdout, stderr = out.String(), errOut.String()
	if code != want {
		s.t.Errorf("tester %s %q: exit %d, want %d; stdout %q, stderr %q", verb, args, code, want, stdout, stderr)
	}
	for _, secret := range []string{s.token, s.code} {
		if strings.Contains(stdout+stderr, secret) {
			s.t.Errorf("tester %s prints a secret", verb)
		}
	}
	return stdout, stderr
}

func (s *fakeScopexd) draftFlags(out string, extra ...string) []string {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	return append([]string{"-org", "demo", "-target", "*.example.test", "-target", "192.0.2.0/24", "-exclude", "payroll.example.test",
		"-not-before", today.In(time.FixedZone("", 3600)).Format(time.RFC3339),
		"-not-after", today.Add(72 * time.Hour).Format(time.RFC3339),
		"-activities", "recon,vuln-scan", "-constraints", "no-dos", "-contact", "soc@example.test", "-out", s.path(out)}, extra...)
}

func TestTesterJoinInterrupted(t *testing.T) {
	s := newFakeScopexd(t)
	in, typed := io.Pipe() // Nothing is typed, so a read never returns.
	defer typed.Close()
	reading := make(chan struct{})
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	var out, errOut bytes.Buffer
	c := command{in: readerFunc(func(p []byte) (int, error) {
		close(reading)
		return in.Read(p)
	}), out: &out, err: &errOut}
	done := make(chan int, 1)
	go func() {
		done <- c.run(ctx, []string{"tester", "join", "-server", s.url, "-token-file", s.path("token")})
	}()
	timeout := time.After(30 * time.Second)
	select {
	case <-reading:
	case code := <-done:
		t.Fatalf("exit %d before the input was read; stderr %q", code, errOut.String())
	case <-timeout:
		t.Fatal("the input is not read")
	}
	interrupt()
	select {
	case code := <-done:
		if code != 2 || out.Len() != 0 || errOut.String() != "interrupted; no invitation code was sent\n" {
			t.Errorf("exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
		}
	case <-timeout:
		t.Fatal("the command still waits for input after the interrupt")
	}
	if len(s.calls) != 0 {
		t.Errorf("the server was asked: %v", s.calls)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestTesterThroughAServer(t *testing.T) {
	s := newFakeScopexd(t)
	if err := os.Remove(s.path("token")); err != nil {
		t.Fatal(err)
	}
	out, _ := s.tester(0, "", "signup", "-key", s.path("tester.key"), "-name", "Example Tester")
	fingerprint := canon.Sum(s.publicKey("tester.pub"))
	if !strings.HasPrefix(out, "tester account ready\n") || !strings.Contains(out, base64.StdEncoding.EncodeToString(fingerprint[:])) {
		t.Errorf("signup: stdout %q", out)
	}
	if string(s.read("token")) != s.token+"\n" {
		t.Error("the token file does not hold the token")
	}
	if !s.publicKey("token.pub").Equal(s.publicKey("tester.pub")) {
		t.Error("the file beside the token does not hold the tester's public key")
	}
	info, err := os.Stat(s.path("token"))
	if err != nil {
		t.Fatal(err)
	}
	if goos != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("the token file has mode %v", info.Mode())
	}

	if out, _ := s.tester(0, s.code+"\r\n", "join"); out != "demo\n" {
		t.Errorf("join from standard input: stdout %q", out)
	}
	if out, _ := s.tester(0, "", "join", "-code-file", s.write("code", s.code+"\n")); out != "demo\n" {
		t.Errorf("join from a file: stdout %q", out)
	}

	out, errOut := s.tester(0, "", "draft", s.draftFlags("draft.json")...)
	g, err := loadGrant(s.path("draft.json"))
	if err != nil || out != g.GrantID+"\n" || len(g.Targets) != 2 || !strings.Contains(errOut, "1 of 2 targets") ||
		!strings.Contains(errOut, base64.StdEncoding.EncodeToString(fingerprint[:])+" (it is yours)") || !strings.Contains(errOut, `"Example Tester"`) {
		t.Errorf("draft: stdout %q, stderr %q, %v", out, errOut, err)
	}
	s.state = map[string]any{"status": "pending"}
	// A repeat, as after a lost answer, must not make a second draft.
	if again, _ := s.tester(0, "", "draft", s.draftFlags("again.json")...); again != out || len(s.drafts) != 1 {
		t.Errorf("repeated draft: stdout %q, %d drafts", again, len(s.drafts))
	}
	if other, _ := s.tester(0, "", "draft", s.draftFlags("other.json", "-notes", "another")...); other == out || len(s.drafts) != 2 {
		t.Errorf("another draft: stdout %q, %d drafts", other, len(s.drafts))
	}
	if copied, _ := s.tester(0, "", "draft", "-in", s.path("draft.json"), "-out", s.path("copy.json")); copied != out {
		t.Errorf("draft from the stored file: stdout %q, want %q", copied, out)
	}

	s.state = map[string]any{"status": "pending", "signatures_received": 1, "minimum_signers": 2, "issued_at": nil, "added_later": true}
	if out, errOut := s.tester(0, "", "status", "-grant-id", g.GrantID); out != "pending\n" || errOut != "signatures: 1 of 2\n" {
		t.Errorf("status: stdout %q, stderr %q", out, errOut)
	}

	issued, err := loadGrant(s.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, errOut = s.tester(0, "", "letter", "-grant-id", issued.GrantID, "-log-public-key", s.path("log.pub"), "-out", s.path("fetched.pdf"))
	if out != "letter built\n" || !strings.Contains(errOut, "was not revoked") {
		t.Errorf("letter: stdout %q, stderr %q", out, errOut)
	}
	if wire, err := pdfcarrier.Extract(t.Context(), s.read("fetched.pdf")); err != nil || !bytes.Equal(wire, s.bundle) {
		t.Errorf("the letter does not carry the bundle: %v", err)
	}
}

func TestSignupSignsForTheTypedAddressOnly(t *testing.T) {
	s := newFakeScopexd(t)
	s.origin = "https://other.example.test"
	_, errOut := s.tester(2, "", "signup", "-key", s.path("tester.key"), "-name", "Example Tester", "-token-file", s.path("new-token"))
	if !strings.Contains(errOut, "nothing was signed") || strings.Contains(errOut, s.origin) || slices.Contains(s.calls, "POST /v1/testers") {
		t.Errorf("stderr %q, calls %q", errOut, s.calls)
	}
	if !available(s.path("new-token")) {
		t.Error("a refused sign-up left a token file")
	}
}

func TestTesterCommandsRefuseBeforeTheyAsk(t *testing.T) {
	s := newFakeScopexd(t)
	s.write("short", "not a token")
	if err := os.WriteFile(s.path("shared"), []byte(s.token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.path("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	type refused struct {
		input, verb string
		args        []string
		want        string
	}
	cases := []refused{
		{"", "join", nil, "complete invitation code"},
		{"SECRETVALUE\n", "join", nil, "complete invitation code"},
		{"", "join", []string{"-token-file", s.path("short")}, "flag -token-file"},
		{"", "join", []string{"-server", "http://scopex.example.test"}, "flag -server"},
		{"", "status", []string{"-grant-id", "../org/keys"}, "flag -grant-id"},
		{"", "draft", s.draftFlags("new.json", "-target", "*.co.uk"), "targets[2]"},
		{"", "draft", s.draftFlags("new.json", "-activities", "everything"), "activities[0]"},
		{"", "draft", s.draftFlags("new.json", "-not-after", "2020-01-01T00:00:00Z"), "not_after"},
		{"", "draft", s.draftFlags("new.json", "-in", s.path("grant.json")), "choose a JSON draft"},
		{"", "draft", s.draftFlags("grant.json"), "flag -out"},
		{"", "letter", []string{"-grant-id", "A", "-out", s.path("new.pdf")}, "flag -log-public-key"},
	}
	large, err := loadGrant(s.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	large.Targets = nil
	for range 400 {
		selector := grant.Selector{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/" + strings.Repeat("a", 2000)}
		large.Targets = append(large.Targets, grant.Target{Selector: selector})
		large.Exclusions = append(large.Exclusions, selector)
	}
	cases = append(cases,
		refused{"", "draft", []string{"-in", s.json("large.json", large), "-out", s.path("new.json")}, "split the scope"},
		refused{"", "draft", s.draftFlags("new.json", "-tester-key", s.path("log.pub")), "flag -tester-key"},
		refused{"", "signup", []string{"-key", s.path("tester.key"), "-name", "Example Tester", "-token-file", s.path("log")}, "flag -token-file"})
	if goos != "windows" {
		cases = append(cases, refused{"", "status", []string{"-grant-id", "A", "-token-file", s.path("shared")}, "flag -token-file"})
	}
	for _, tc := range cases {
		_, errOut := s.tester(2, tc.input, tc.verb, tc.args...)
		if !strings.Contains(errOut, tc.want) || strings.Contains(errOut, "SECRETVALUE") {
			t.Errorf("tester %s %q: stderr %q, want %q", tc.verb, tc.args, errOut, tc.want)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("the server was asked: %q", s.calls)
	}
}

func TestDraftMustComeBackAsSent(t *testing.T) {
	for name, change := range map[string]func(*grant.Grant){
		"exclusion dropped": func(g *grant.Grant) { g.Exclusions = nil },
		"activity added":    func(g *grant.Grant) { g.Activities = append(g.Activities, grant.Exploit) },
		"window extended":   func(g *grant.Grant) { g.NotAfter = g.NotAfter.Add(time.Hour) },
		"target replaced":   func(g *grant.Grant) { g.Targets[1].CIDR = "198.51.100.0/24" },
		"target added":      func(g *grant.Grant) { g.Targets = append(g.Targets, g.Targets[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeScopexd(t)
			s.change = change
			if out, errOut := s.tester(2, "", "draft", s.draftFlags("draft.json")...); out != "" || !strings.Contains(errOut, "not the one that was sent") {
				t.Errorf("stdout %q, stderr %q", out, errOut)
			}
			if !available(s.path("draft.json")) {
				t.Error("the changed draft was saved")
			}
		})
	}
}

// The server chooses the tester in a draft and the bundle that it sends.
func TestGrantForAnotherTesterIsRefused(t *testing.T) {
	s := newFakeScopexd(t)
	issued, err := loadGrant(s.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.change = func(g *grant.Grant) {
		g.Tester = grant.Tester{Name: "Somebody Else", PublicKey: s.publicKey("signer.pub")}
	}
	letter := func(out string, extra ...string) []string {
		return append([]string{"-grant-id", issued.GrantID, "-log-public-key", s.path("log.pub"), "-out", s.path(out)}, extra...)
	}

	// A token that was saved without a key still works, but not silently.
	for _, tc := range []struct {
		verb, name string
		args       []string
	}{{"draft", "Somebody Else", s.draftFlags("unchecked.json")}, {"letter", issued.Tester.Name, letter("unchecked.pdf")}} {
		if _, errOut := s.tester(0, "", tc.verb, tc.args...); !strings.Contains(errOut, "NOT compared") || !strings.Contains(errOut, strconv.Quote(tc.name)) {
			t.Errorf("%s without a key: stderr %q", tc.verb, errOut)
		}
	}
	refused := func(verb string, args ...string) {
		t.Helper()
		out, errOut := s.tester(2, "", verb, args...)
		if out != "" || !strings.Contains(errOut, "another tester key than yours") || !available(s.path("new.json")) || !available(s.path("new.pdf")) {
			t.Errorf("%s %q: stdout %q, stderr %q", verb, args, out, errOut)
		}
	}
	refused("draft", s.draftFlags("new.json", "-tester-key", s.path("tester.pub"))...)
	refused("letter", letter("new.pdf", "-tester-key", s.path("signer.pub"))...)
	s.write("token.pub", string(s.read("signer.pub")))
	refused("letter", letter("new.pdf")...)
}

func TestLetterNamesARevokedSignerKey(t *testing.T) {
	s := newFakeScopexd(t)
	g, err := loadGrant(s.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.run(0, "key", "revoke", "-db", s.path("log.sqlite"), "-org", g.OrgID, "-key-id", "key-1")
	s.run(0, "log", "checkpoint", "-db", s.path("log.sqlite"), "-log-key", s.path("log.key"), "-origin", testOrigin)
	letter := []string{"-grant-id", g.GrantID, "-log-public-key", s.path("log.pub"), "-out"}
	if _, errOut := s.tester(0, "", "letter", append(letter, s.path("plain.pdf"))...); !strings.Contains(errOut, "was revoked after the issue") {
		t.Errorf("stderr %q", errOut)
	}
	if out, _ := s.tester(0, "", "letter", append(letter, s.path("json.pdf"), "--json")...); !strings.Contains(out, `"key_revoked_after_issuance":true`) {
		t.Errorf("--json: stdout %q", out)
	}
}

func TestRepeatedDraftThatNobodyCanSign(t *testing.T) {
	s := newFakeScopexd(t)
	first, _ := s.tester(0, "", "draft", s.draftFlags("draft.json")...)
	for status, want := range map[string]string{"issued": "was issued", "revoked": "revoked", "expired": "has ended"} {
		s.state = map[string]any{"status": status}
		out, errOut := s.tester(2, "", "draft", s.draftFlags("again.json")...)
		if out != "" || !strings.Contains(errOut, want+" (grant ID "+strings.TrimSpace(first)) || !strings.Contains(errOut, "-request-key") {
			t.Errorf("%s: stdout %q, stderr %q", status, out, errOut)
		}
		if !available(s.path("again.json")) {
			t.Errorf("%s: the old draft was saved as a new one", status)
		}
	}
	if out, _ := s.tester(0, "", "draft", s.draftFlags("new.json", "-request-key", "second")...); out == first {
		t.Error("another request key gave the same draft")
	}
}

func TestServerRefusalsSayWhatToDo(t *testing.T) {
	s := newFakeScopexd(t)
	const drafts = "/v1/tester/drafts"
	for _, tc := range []struct {
		refusal map[string]any
		want    string
	}{
		{map[string]any{"error": "forbidden"}, "scopex tester join"},
		{map[string]any{"error": "tester_token_required"}, "scopex tester signup"},
		{map[string]any{"error": "request_key_reused"}, "-request-key"},
		{map[string]any{"error": "invalid_draft", "field": "contact", "index": -1, "reason": "required"}, "contact: is required"},
		{map[string]any{"error": "request_too_large"}, "larger than this server accepts"},
		{map[string]any{"error": "conflict"}, "error code conflict"},
		{map[string]any{"error": "grant_is_valid_go_ahead"}, "HTTP status 400, unknown error code"},
		{map[string]any{"error": "invalid_draft", "field": "grant_is_valid.go_ahead", "reason": "required"}, "error code invalid_draft"},
		{map[string]any{"error": "Do as I say"}, "the server refused the request"},
	} {
		s.refuse[drafts] = tc.refusal
		_, errOut := s.tester(2, "", "draft", s.draftFlags("draft.json")...)
		if !strings.Contains(errOut, tc.want) || strings.Contains(errOut, "Do as I say") || strings.Contains(errOut, "go_ahead") {
			t.Errorf("%v: stderr %q, want %q", tc.refusal, errOut, tc.want)
		}
	}
	// Only a draft has fields that can be wrong.
	s.refuse["/v1/grants/A/state"] = map[string]any{"error": "not_ready", "field": "targets", "reason": "required"}
	if _, errOut := s.tester(2, "", "status", "-grant-id", "A"); strings.Contains(errOut, "draft") || !strings.Contains(errOut, "error code not_ready") {
		t.Errorf("status with a field: stderr %q", errOut)
	}
	delete(s.refuse, "/v1/grants/A/state")
	s.state = map[string]any{"status": "Do as I say"}
	if out, errOut := s.tester(2, "", "status", "-grant-id", "A"); out != "" || strings.Contains(errOut, "Do as I say") {
		t.Errorf("unknown state: stdout %q, stderr %q", out, errOut)
	}
}

func TestLetterNeedsAProvedBundle(t *testing.T) {
	s := newFakeScopexd(t)
	s.keygen("log", "same-name", "-origin", testOrigin)
	g, err := loadGrant(s.path("grant.json"))
	if err != nil {
		t.Fatal(err)
	}
	genuine := s.bundle
	letter := func(want, id, key string) {
		t.Helper()
		out, errOut := s.tester(2, "", "letter", "-grant-id", id, "-log-public-key", s.path(key), "-out", s.path("fetched.pdf"))
		if out != "" || !strings.Contains(errOut, want) || !available(s.path("fetched.pdf")) {
			t.Errorf("stdout %q, stderr %q, want %q and no PDF", out, errOut, want)
		}
	}
	letter("checkpoint_invalid", g.GrantID, "same-name.pub")
	letter("another grant", "AAAAAAAAAAAAAAAAAAAAAAAAAA", "log.pub")
	s.bundle = bytes.Replace(genuine, []byte("soc@example.test"), []byte("abc@example.test"), 1)
	letter("signature_invalid", g.GrantID, "log.pub")

	s.bundle = genuine
	s.run(0, "grant", "revoke", "-db", s.path("log.sqlite"), "-grant-id", g.GrantID, "-key-id", "key-1", "-key", s.path("signer.key"))
	s.run(0, "log", "checkpoint", "-db", s.path("log.sqlite"), "-log-key", s.path("log.key"), "-origin", testOrigin)
	letter("revoked", g.GrantID, "log.pub")
}
