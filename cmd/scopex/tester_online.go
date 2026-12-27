package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/remote"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// This file is the tester's way through a scopexd server: account, invitation,
// draft, state and letter. What a server answers is data. Nothing of it is
// printed that does not have the expected form, and a letter is only built from
// a bundle that the pinned log key proves.

func init() {
	extraCommands["tester signup"] = func(c *command) handler { return c.testerSignupOnline }
	extraCommands["tester join"] = func(c *command) handler { return c.testerJoin }
	extraCommands["tester draft"] = func(c *command) handler { return c.testerDraft }
	extraCommands["tester status"] = func(c *command) handler { return c.testerStatus }
	extraCommands["tester letter"] = func(c *command) handler { return c.testerLetter }
}

const (
	descOnlineServer = "Public origin `URL` of the scopexd server, such as https://scopex.example.test. Type it yourself, as its operator gave it to you. Required."
	descTokenFile    = "Private `file` with the token from 'scopex tester signup'. Required."
	descOnlineGrant  = "Grant `ID`, as 'scopex tester draft' printed it. Required."
	descOwnKey       = "Your Ed25519 public key `file`. A grant for another key is refused. Default: the file that 'scopex tester signup' wrote beside the token file."

	answerBytes = 64 << 10
	// maxDraftBytes leaves room for what the bundle adds to the grant, such as a
	// timestamp proof, below the largest bundle that a letter can carry.
	maxDraftBytes = pdfcarrier.MaxBundleBytes - 512<<10
)

// Words from a server are printed only if they stand here. Any other word could
// be made up to read like a result.
var (
	knownCodes = []string{"busy", "conflict", "csrf", "expected_json", "forbidden", "internal_error", "invalid_draft", "invalid_json",
		"invalid_request", "invalid_url", "key_proof_invalid", "log_behind_witness", "log_damaged", "method_not_allowed", "not_found",
		"not_ready", "quota_exceeded", "rate_limited", "request_key_reused", "request_timeout", "request_too_large",
		"tester_token_required", "unexpected_body", "waiting_for_witnesses"}
	knownFields = []string{"v", "org_id", "tester_id", "request_key", "log_origin", "org_domains", "tester.name", "tester.public_key",
		"targets", "exclusions", "not_before", "not_after", "activities", "constraints.flags", "constraints.business_hours",
		"constraints.business_hours.timezone", "constraints.business_hours.start", "constraints.business_hours.end", "contact", "notes"}
)

var errAnswer = errors.New("the server's answer is not usable; check that -server is the address of a Scopex server and that this program is up to date")

// account is a server with the tester's token for it.
type account struct {
	*remote.Client
	token string
}

func onlineServer(f *flag.FlagSet, origin string) (*remote.Client, error) {
	if err := flagsRequired(f, "server"); err != nil {
		return nil, err
	}
	client, err := remote.NewWithTimeout(origin, remote.InteractiveTimeout)
	if err != nil {
		return nil, flagError(f, "server", "must be an HTTPS origin without a path, for example https://scopex.example.test")
	}
	return client, nil
}

func openAccount(f *flag.FlagSet, origin, tokenPath string) (account, error) {
	client, err := onlineServer(f, origin)
	if err != nil {
		return account{}, err
	}
	if err := flagsRequired(f, "token-file"); err != nil {
		return account{}, err
	}
	raw, err := privateBytes(tokenPath)
	token := strings.TrimSpace(string(raw))
	if err != nil || !authz.ValidToken(token) {
		return account{}, flagError(f, "token-file", "must name a file with a token from 'scopex tester signup' that only its owner can read (mode 0600)")
	}
	return account{client, token}, nil
}

// ownKeyFile names the file beside a token that holds the public key of its account.
func ownKeyFile(tokenPath string) string { return tokenPath + ".pub" }

// ownKey returns the tester's own public key, because the server's word cannot
// show whom a grant is for. It is nil for a token that was saved without one.
func ownKey(f *flag.FlagSet, tokenPath, keyPath string) (ed25519.PublicKey, error) {
	if keyPath != "" {
		key, err := publicEd(keyPath)
		if err != nil {
			return nil, flagError(f, "tester-key", "must name a file with your Ed25519 public key")
		}
		return key, nil
	}
	if available(ownKeyFile(tokenPath)) {
		return nil, nil
	}
	key, err := publicEd(ownKeyFile(tokenPath))
	if err != nil {
		return nil, errors.New("the file beside the token file, with .pub added to its name, does not hold your Ed25519 public key; give the key with -tester-key")
	}
	return key, nil
}

// showTester says whom a grant names, and adds it to the JSON answer. own is nil
// if there was no key to compare with.
func (c *command) showTester(tester grant.Tester, own ed25519.PublicKey, result map[string]any) {
	digest := canon.Sum(tester.PublicKey)
	fingerprint := base64.StdEncoding.EncodeToString(digest[:])
	result["tester_key_fingerprint"] = fingerprint
	result["tester_key_checked"] = own != nil
	result["untrusted_text"] = map[string]string{"tester_name": tester.Name}
	if c.json {
		return
	}
	compared := "it is yours"
	if own == nil {
		compared = "NOT compared with yours: do that, or give your public key with -tester-key"
	}
	fmt.Fprintf(c.err, "tester key: SHA-256 %s (%s)\ntester name, written by the tester and checked by nobody: %s\n",
		fingerprint, compared, strconv.Quote(shown(tester.Name)))
}

// ask sends a request and reads the JSON object of the answer.
func (a account) ask(ctx context.Context, method, path string, body any) (answer, error) {
	r := remote.Request{Method: method, Path: path, Token: a.token, Limit: answerBytes}
	if body != nil {
		wire, err := canon.Marshal(body)
		if err != nil {
			return nil, err
		}
		r.Body = wire
	}
	raw, err := a.Do(ctx, r)
	if err != nil {
		return nil, err
	}
	var members answer
	if canon.Decode(raw, &members) != nil || members == nil {
		return nil, errAnswer
	}
	return members, nil
}

// explain turns a refusal into what the tester can do. known holds the texts for
// the error codes that mean something special to one command.
func explain(err error, known map[string]string) error {
	failed, ok := errors.AsType[*remote.Error](err)
	if !ok {
		return err
	}
	wait := "later"
	if failed.RetryAfter > 0 {
		wait = "in " + failed.RetryAfter.String()
	}
	switch text := known[failed.Code]; {
	case text != "":
		return errors.New(text)
	case failed.Code == "tester_token_required":
		return errors.New("the server does not know the token: it has ended, or another server made it. Get a new one with 'scopex tester signup' and the same key")
	case failed.Code == "quota_exceeded":
		return errors.New("a limit of the server is reached; ask its operator, or try again " + wait)
	case failed.Kind == remote.ErrRateLimited && failed.RetryAfter > 0:
		return errors.New("the server takes no more requests from here for now; try again " + wait)
	case slices.Contains(knownCodes, failed.Code):
		return fmt.Errorf("%w (error code %s)", err, failed.Code)
	case failed.Code != "":
		return fmt.Errorf("%w (HTTP status %d, unknown error code)", err, failed.Status)
	}
	return err
}

func (c *command) testerSignupOnline(ctx context.Context, args []string) (int, error) {
	f := flags("tester signup")
	server := f.String("server", "", descOnlineServer)
	keyPath := f.String("key", "", descTesterKey+" It stays here: only the public key and a signature are sent.")
	name := f.String("name", "", "Tester `name` for the account, up to 200 characters. It stands in every grant. Required.")
	tokenPath := f.String("token-file", "", "New private `file` for the token. It must not already exist. Your public key is written beside it, "+
		"to the same name with .pub added. Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	client, err := onlineServer(f, *server)
	if err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "key", "name"); err != nil {
		return 2, err
	}
	if strings.TrimSpace(*name) == "" || !grant.ValidText(*name, 200, false) || strings.ContainsFunc(*name, grant.Disguised) {
		return 2, flagError(f, "name", "must be up to 200 characters, without control or invisible characters")
	}
	if err := checkOutput(f, "token-file", *tokenPath, true); err != nil {
		return 2, err
	}
	private, err := privateEd(*keyPath)
	if err != nil {
		return 2, err
	}
	public := private.Public().(ed25519.PublicKey)
	fingerprint, err := sig.KeyFingerprint(sig.Ed25519, public)
	if err != nil {
		return 2, err
	}
	// The file may be there from an earlier sign-up, or be the key's own one.
	keyFile := ownKeyFile(*tokenPath)
	keySaved := !available(keyFile)
	if keySaved {
		if saved, err := publicEd(keyFile); err != nil || !saved.Equal(public) {
			return 2, flagError(f, "token-file", "needs the same name with .pub added for your public key, and that file holds something else; choose another path")
		}
	}

	guest := account{Client: client}
	served, err := guest.ask(ctx, http.MethodGet, "/v1/testers/nonce", nil)
	if err != nil {
		return 2, explain(err, nil)
	}
	var nonce []byte
	var origin string
	if served.field("nonce", &nonce) != nil || len(nonce) < 16 || len(nonce) > 64 || served.field("origin", &origin) != nil {
		return 2, errAnswer
	}
	// The signature is made for the address that the user typed. The server's own
	// word is only good for noticing a wrong one.
	if origin != client.Origin() {
		return 2, errors.New("the server has another public origin than the address given with -server, so nothing was signed; ask its operator for the public address")
	}
	created, err := guest.ask(ctx, http.MethodPost, "/v1/testers", map[string]any{"name": *name, "public_key": []byte(public),
		"nonce": nonce, "signature": ed25519.Sign(private, sig.SignUpMessage(client.Origin(), nonce, public))})
	if err != nil {
		return 2, explain(err, map[string]string{
			"key_proof_invalid": "the server did not accept the proof of the key; try again, and if that fails too check that -server is its public address",
		})
	}
	var id, token string
	var expires time.Time
	if created.field("tester_id", &id) != nil || !grant.ValidID(id) || created.field("token", &token) != nil ||
		!authz.ValidToken(token) || created.field("expires_at", &expires) != nil {
		return 2, errAnswer
	}
	if !keySaved {
		err = writeFile(keyFile, []byte(base64.StdEncoding.EncodeToString(public)+"\n"), 0o644)
	}
	if err == nil {
		err = writeFile(*tokenPath, []byte(token+"\n"), 0o600)
	}
	if err != nil {
		return 2, fmt.Errorf("the account exists, but its token was not saved and is lost; sign up again with the same key and another -token-file: %w", err)
	}
	if goos == "windows" {
		fmt.Fprintln(c.err, "warning: Windows gives the token file no owner-only protection; it keeps the access rights of its folder, so keep it in a private one")
	}
	encoded := base64.StdEncoding.EncodeToString(fingerprint[:])
	return 0, c.output(map[string]any{"tester_id": id, "fingerprint": encoded, "expires_at": expires},
		fmt.Sprintf("tester account ready\ntester ID: %s\nfingerprint: %s\ntoken ends: %s", id, encoded, expires.UTC().Format(time.RFC3339)))
}

func (c *command) testerJoin(ctx context.Context, args []string) (int, error) {
	f := flags("tester join")
	server := f.String("server", "", descOnlineServer)
	tokenPath := f.String("token-file", "", descTokenFile)
	codePath := f.String("code-file", "", "Invitation code `file`. Default: standard input. The code never belongs on the command line, "+
		"where other users and the shell history can see it.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	tester, err := openAccount(f, *server, *tokenPath)
	if err != nil {
		return 2, err
	}
	code, err := c.invitationCode(ctx, *codePath)
	if err != nil {
		return 2, err
	}
	joined, err := tester.ask(ctx, http.MethodPost, "/v1/tester/invitations", map[string]string{"invitation_code": code})
	if err != nil {
		return 2, explain(err, map[string]string{
			"not_found": "the invitation code is unknown, was used already or has ended. If an earlier try got no answer it may have worked: " +
				"try 'scopex tester draft'. Otherwise ask the organisation for a new code",
		})
	}
	var org string
	if joined.field("org_id", &org) != nil || !grant.ValidID(org) {
		return 2, errAnswer
	}
	return 0, c.output(map[string]string{"org_id": org}, org)
}

// invitationCode reads the code from a file or one line of standard input. The
// end of ctx ends the wait for that line.
func (c *command) invitationCode(ctx context.Context, path string) (string, error) {
	const limit = 512
	var raw []byte
	if path != "" {
		var err error
		if raw, err = readFile(path, limit); err != nil {
			return "", err
		}
	} else if c.in != nil {
		if file, ok := c.in.(*os.File); ok {
			if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprintln(c.err, "Paste the invitation code and press Enter:")
			}
		}
		// Nothing can stop a read from a terminal, so it is left behind. The
		// program ends right after it.
		done := make(chan error, 1)
		var line []byte
		go func() {
			var err error
			line, err = bufio.NewReader(io.LimitReader(c.in, limit)).ReadBytes('\n')
			done <- err
		}()
		select {
		case <-ctx.Done():
			return "", errors.New("interrupted; no invitation code was sent")
		case err := <-done:
			if err != nil && err != io.EOF {
				return "", errors.New("could not read the invitation code from standard input")
			}
			raw = line
		}
	}
	code := strings.TrimSpace(string(raw))
	if !authz.ValidToken(code) {
		return "", errors.New("this is not a complete invitation code: it has 43 characters, which are letters, digits, hyphens and underscores")
	}
	return code, nil
}

// draftBody is the request for a new draft. The server adds the tester, the
// organisation's domains, the log origin and the time of issue.
type draftBody struct {
	OrgID       string            `json:"org_id"`
	RequestKey  string            `json:"request_key,omitempty"`
	Targets     []grant.Target    `json:"targets"`
	Exclusions  []grant.Exclusion `json:"exclusions"`
	NotBefore   time.Time         `json:"not_before"`
	NotAfter    time.Time         `json:"not_after"`
	Activities  []grant.Activity  `json:"activities"`
	Constraints grant.Constraints `json:"constraints"`
	Contact     string            `json:"contact"`
	Notes       string            `json:"notes"`
}

func (c *command) testerDraft(ctx context.Context, args []string) (int, error) {
	f := flags("tester draft")
	server := f.String("server", "", descOnlineServer)
	tokenPath := f.String("token-file", "", descTokenFile)
	in := f.String("in", "", "JSON draft `file`, instead of the draft flags. The server replaces the tester, the domains, the log origin and the time of issue in it.")
	keyPath := f.String("tester-key", "", descOwnKey)
	out := f.String("out", "", newFile("canonical grant")+" It gets the draft as the server stored it. Required.")
	requestKey := f.String("request-key", "", "`Key` that marks repeats of one request, up to 64 letters, digits, dots, hyphens and underscores. "+
		"Default: worked out from the content of the draft, so that the same draft is not stored twice.")
	org := f.String("org", "", descOrg)
	var targets, exclusions stringsFlag
	f.Var(&targets, "target", "Scope `selector`. Repeatable, at least one is required. "+descSelectors)
	f.Var(&exclusions, "exclude", "Excluded `selector`, in the same forms as -target. Repeatable. An excluded address range does not cover host names that resolve into it.")
	start := f.String("not-before", "", "Start `time` in RFC 3339, for example 2026-12-18T09:30:00Z. Required.")
	end := f.String("not-after", "", "End `time` in RFC 3339, at most 90 days after the start. Required.")
	activities := f.String("activities", "", descActivities)
	constraints := f.String("constraints", "", descConstraints)
	timezone := f.String("timezone", "", "IANA time zone `name` for business hours, for example Europe/London.")
	businessStart := f.String("business-start", "", "Local start `time` of business hours, as HH:MM.")
	businessEnd := f.String("business-end", "", "Local end `time` of business hours, as HH:MM.")
	contact := f.String("contact", "", "Emergency contact `details`. Required.")
	notes := f.String("notes", "", "Optional `notes`.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, "notes"); err != nil {
		return 2, err
	}
	tester, err := openAccount(f, *server, *tokenPath)
	if err != nil {
		return 2, err
	}
	own, err := ownKey(f, *tokenPath, *keyPath)
	if err != nil {
		return 2, err
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	if *requestKey != "" && (len(*requestKey) > 64 || !grant.ValidID(*requestKey)) {
		return 2, flagError(f, "request-key", "must be up to 64 letters, digits, dots, hyphens and underscores, and start with a letter or digit")
	}

	var draft grant.Grant
	if *in != "" {
		mixed := false
		f.Visit(func(fl *flag.Flag) {
			mixed = mixed || !slices.Contains([]string{"server", "token-file", "tester-key", "in", "out", "request-key"}, fl.Name)
		})
		if mixed {
			return 2, errors.New("choose a JSON draft or draft flags")
		}
		data, err := readFile(*in, canon.MaxJSONBytes)
		if err != nil {
			return 2, err
		}
		if draft, err = grant.DecodeDraft(data); err != nil {
			return 2, err
		}
	} else {
		if err := flagsRequired(f, "org", "target", "not-before", "not-after", "activities", "contact"); err != nil {
			return 2, err
		}
		draft.OrgID, draft.Contact, draft.Notes = *org, *contact, *notes
		if draft.NotBefore, err = instant(*start, time.Time{}); err != nil {
			return 2, fmt.Errorf("-not-before: %w", err)
		}
		if draft.NotAfter, err = instant(*end, time.Time{}); err != nil {
			return 2, fmt.Errorf("-not-after: %w", err)
		}
		for i, target := range targets {
			selector, err := grant.ParseSelector(target)
			if err != nil {
				return 2, fmt.Errorf("-target number %d: %w", i+1, err)
			}
			draft.Targets = append(draft.Targets, grant.Target{Selector: selector})
		}
		for i, exclusion := range exclusions {
			selector, err := grant.ParseSelector(exclusion)
			if err != nil {
				return 2, fmt.Errorf("-exclude number %d: %w", i+1, err)
			}
			draft.Exclusions = append(draft.Exclusions, selector)
		}
		for _, name := range strings.Split(*activities, ",") {
			draft.Activities = append(draft.Activities, grant.Activity(name))
		}
		if *constraints != "" {
			for _, name := range strings.Split(*constraints, ",") {
				draft.Constraints.Flags = append(draft.Constraints.Flags, grant.ConstraintFlag(name))
			}
		}
		if *timezone != "" || *businessStart != "" || *businessEnd != "" {
			draft.Constraints.BusinessHours = &grant.BusinessHours{Timezone: *timezone, Start: *businessStart, End: *businessEnd}
		}
	}
	draft, err = checkDraft(draft)
	if err != nil {
		return 2, fmt.Errorf("the draft was not sent: %w", err)
	}
	body := draftBody{OrgID: draft.OrgID, Targets: draft.Targets, Exclusions: draft.Exclusions, NotBefore: draft.NotBefore,
		NotAfter: draft.NotAfter, Activities: draft.Activities, Constraints: draft.Constraints, Contact: draft.Contact, Notes: draft.Notes}
	if body.RequestKey = *requestKey; body.RequestKey == "" {
		content, err := canon.Marshal(body)
		if err != nil {
			return 2, err
		}
		digest := canon.Sum(content)
		body.RequestKey = hex.EncodeToString(digest[:])
	}
	wire, err := canon.Marshal(body)
	if err != nil {
		return 2, err
	}
	if len(wire) > maxDraftBytes {
		return 2, fmt.Errorf("the draft was not sent: it has %d bytes, and a grant of more than %d may not fit into a letter with its proofs; split the scope into several drafts",
			len(wire), maxDraftBytes)
	}
	stored, status, err := tester.DoStatus(ctx, remote.Request{Method: http.MethodPost, Path: "/v1/tester/drafts", Body: wire,
		Token: tester.token, Limit: pdfcarrier.MaxBundleBytes})
	if err != nil {
		if failed, ok := errors.AsType[*remote.Error](err); ok && failed.Field != nil && slices.Contains(knownFields, failed.Field.Field) {
			return 2, fmt.Errorf("the server refused the draft: %w", failed.Field)
		}
		explained := explain(err, map[string]string{
			"forbidden":          "the organisation has not allowed your key, or -org names another one; ask it for an invitation and redeem that with 'scopex tester join'",
			"request_key_reused": "an earlier draft with other content has this -request-key; choose another key",
			"request_too_large":  "the draft is larger than this server accepts; split the scope into several drafts, or ask its operator",
		})
		if errors.Is(err, remote.ErrUnreachable) {
			explained = fmt.Errorf("%w; the same command does not store a second draft", explained)
		}
		return 2, explained
	}
	g, err := grant.Decode(stored)
	if err != nil {
		return 2, errAnswer
	}
	if !sameDraft(draft, g) {
		return 2, errors.New("the draft that the server stored is not the one that was sent, so it was not saved here; let nobody sign it and ask the operator of the server")
	}
	if own != nil && !own.Equal(ed25519.PublicKey(g.Tester.PublicKey)) {
		return 2, errors.New("the draft that the server stored names another tester key than yours, so it was not saved here; let nobody sign it. " +
			"Check that the token and the key belong together, then ask the operator of the server")
	}
	if status == http.StatusOK {
		if err := c.repeatedDraft(ctx, tester, g.GrantID); err != nil {
			return 2, err
		}
	}
	if err := writeFile(*out, stored, 0o600); err != nil {
		return 2, fmt.Errorf("the server has the draft, but it was not saved here; run the same command again with an unused -out: %w", err)
	}
	asserted := 0
	for _, target := range g.Targets {
		if target.Basis != grant.OrgDomain {
			asserted++
		}
	}
	if asserted != 0 {
		fmt.Fprintf(c.err, "note: %d of %d targets are not under a domain that the organisation proved. They verify as valid-with-warnings at best, and an AI agent refuses them unless its operator accepts the claim\n",
			asserted, len(g.Targets))
	}
	result := map[string]any{"grant_id": g.GrantID}
	c.showTester(g.Tester, own, result)
	return 0, c.output(result, g.GrantID)
}

// repeatedDraft refuses a draft of an earlier request that nobody can sign any
// more. The server gives it back for the same request key in every state.
func (c *command) repeatedDraft(ctx context.Context, tester account, id string) error {
	reply, err := tester.ask(ctx, http.MethodGet, "/v1/grants/"+id+"/state", nil)
	var state grantState
	if err == nil {
		state, err = readState(reply)
	}
	if err != nil {
		fmt.Fprintln(c.err, "note: the server had this draft already, and what became of it could not be asked; run 'scopex tester status'")
		return nil
	}
	became := map[string]string{"issued": "was issued", "revoked": "was issued and revoked", "expired": "has ended"}[state.Status]
	if became == "" {
		return nil
	}
	return fmt.Errorf("no new draft: the same one was sent before and %s (grant ID %s); for a new one choose another -request-key", became, id)
}

// checkDraft applies the rules for a new grant before anything is sent, and
// returns the draft in its normal spelling without the parts that the server
// adds. Placeholders stand for those parts, because no rule of the tester's
// parts depends on them.
func checkDraft(draft grant.Grant) (grant.Grant, error) {
	draft.V, draft.IssuedAt = 0, time.Time{}
	draft.LogOrigin, draft.OrgDomains = localOrigin, []string{"example.test"}
	draft.Tester = grant.Tester{Name: "tester", PublicKey: make([]byte, ed25519.PublicKeySize)}
	draft.Targets = withoutBasis(draft.Targets)
	g, err := grant.New(draft, time.Now().UTC())
	if err != nil {
		return grant.Grant{}, err
	}
	g.Targets = withoutBasis(g.Targets)
	return g, nil
}

// withoutBasis leaves it to the server, which knows the organisation's domains,
// to say which targets are under them.
func withoutBasis(targets []grant.Target) []grant.Target {
	bare := slices.Clone(targets)
	for i := range bare {
		bare[i].Basis = ""
	}
	return bare
}

// sameDraft reports whether the stored grant says what was sent. Only the parts
// that the server adds may differ.
func sameDraft(sent, stored grant.Grant) bool {
	if len(sent.Targets) != len(stored.Targets) {
		return false
	}
	sent.V, sent.LogOrigin, sent.GrantID, sent.OrgDomains, sent.Tester, sent.Salt, sent.IssuedAt =
		stored.V, stored.LogOrigin, stored.GrantID, stored.OrgDomains, stored.Tester, stored.Salt, stored.IssuedAt
	sent.Targets = slices.Clone(sent.Targets)
	for i := range sent.Targets {
		sent.Targets[i].Basis = stored.Targets[i].Basis
	}
	want, err := sent.Canonical()
	if err != nil {
		return false
	}
	got, err := stored.Canonical()
	return err == nil && bytes.Equal(want, got)
}

// grantState is what the server says about a draft or grant of the tester.
type grantState struct {
	Status     string     `json:"status"`
	Signatures *int       `json:"signatures_received,omitempty"`
	Minimum    *int       `json:"minimum_signers,omitempty"`
	IssuedAt   *time.Time `json:"issued_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func readState(a answer) (grantState, error) {
	var state grantState
	if a.field("status", &state.Status) != nil ||
		!slices.Contains([]string{"pending", "issued", "revoked", "expired"}, state.Status) {
		return grantState{}, errAnswer
	}
	for name, dst := range map[string]any{"signatures_received": &state.Signatures, "minimum_signers": &state.Minimum,
		"issued_at": &state.IssuedAt, "revoked_at": &state.RevokedAt} {
		if raw, ok := a[name]; ok && canon.Decode(raw, dst) != nil {
			return grantState{}, errAnswer
		}
	}
	return state, nil
}

// onlineGrant checks an ID that becomes part of a path.
func onlineGrant(f *flag.FlagSet, id string) error {
	if err := flagsRequired(f, "grant-id"); err != nil {
		return err
	}
	if !grant.ValidID(id) {
		return flagError(f, "grant-id", "is not a grant ID")
	}
	return nil
}

func (c *command) testerStatus(ctx context.Context, args []string) (int, error) {
	f := flags("tester status")
	server := f.String("server", "", descOnlineServer)
	tokenPath := f.String("token-file", "", descTokenFile)
	id := f.String("grant-id", "", descOnlineGrant)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	tester, err := openAccount(f, *server, *tokenPath)
	if err != nil {
		return 2, err
	}
	if err := onlineGrant(f, *id); err != nil {
		return 2, err
	}
	reply, err := tester.ask(ctx, http.MethodGet, "/v1/grants/"+*id+"/state", nil)
	if err != nil {
		return 2, explain(err, map[string]string{
			"not_found": "the server has no draft or grant with this ID for your account; a draft that nobody signs is deleted after 14 days or at the end of its window",
		})
	}
	state, err := readState(reply)
	if err != nil {
		return 2, err
	}
	if !c.json {
		if state.Status == "pending" && state.Signatures != nil && state.Minimum != nil {
			fmt.Fprintf(c.err, "signatures: %d of %d\n", *state.Signatures, *state.Minimum)
		}
		if state.IssuedAt != nil {
			fmt.Fprintln(c.err, "issued at: "+state.IssuedAt.UTC().Format(time.RFC3339))
		}
		if state.RevokedAt != nil {
			fmt.Fprintln(c.err, "revoked at: "+state.RevokedAt.UTC().Format(time.RFC3339))
		}
	}
	return 0, c.output(state, state.Status)
}

func (c *command) testerLetter(ctx context.Context, args []string) (int, error) {
	f := flags("tester letter")
	server := f.String("server", "", descOnlineServer+" The letter prints it, so that a reader can check revocation.")
	tokenPath := f.String("token-file", "", descTokenFile)
	keyPath := f.String("tester-key", "", descOwnKey)
	id := f.String("grant-id", "", descOnlineGrant)
	out := f.String("out", "", newFile("PDF")+" Required.")
	logPublicKey := f.String("log-public-key", "", descLogPublic+" Get it from the operator by another way than this server. Required.")
	origin := f.String("origin", "", descPinnedOrig)
	rpID := f.String("rp-id", "", descRP+" Default: the host name of -server.")
	userVerification := f.Bool("require-user-verification", true, descVerifyPasskey)
	var origins stringsFlag
	f.Var(&origins, "allowed-origin", descOrigins+" Default: the origin of -server.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	tester, err := openAccount(f, *server, *tokenPath)
	if err != nil {
		return 2, err
	}
	if err := onlineGrant(f, *id); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "log-public-key"); err != nil {
		return 2, err
	}
	own, err := ownKey(f, *tokenPath, *keyPath)
	if err != nil {
		return 2, err
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	key, name, err := logTrust(*logPublicKey, *origin)
	if err != nil {
		return 2, err
	}
	address, err := url.Parse(tester.Origin())
	if err != nil {
		return 2, err
	}
	// scopexd makes its passkeys for its own address, which the user typed.
	if *rpID == "" {
		*rpID = address.Hostname()
	}
	if len(origins) == 0 {
		origins = stringsFlag{tester.Origin()}
	}
	wire, err := tester.Do(ctx, remote.Request{Method: http.MethodGet, Path: "/v1/grants/" + *id + "/bundle",
		Token: tester.token, Limit: pdfcarrier.MaxBundleBytes})
	if err != nil {
		return 2, explain(err, map[string]string{
			"not_found": "the server has no issued grant with this ID for your account; 'scopex tester status' says whether it still waits for signatures",
		})
	}
	revocations := &serverRevocations{client: tester.Client}
	verdict, err := authenticateBundle(ctx, wire, verify.Policy{LogOrigin: name, LogVerifierKey: key, RevocationStatus: revocations,
		WebAuthn: sig.WebAuthnPolicy{RPID: *rpID, Origins: origins, RequireUserVerification: *userVerification}})
	if err != nil {
		return 2, err
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		return 2, err
	}
	if b.Grant.GrantID != *id {
		return 2, errors.New("no PDF written: the server sent the bundle of another grant")
	}
	if own != nil && !own.Equal(ed25519.PublicKey(b.Grant.Tester.PublicKey)) {
		return 2, errors.New("no PDF written: the grant names another tester key than yours, so it does not allow you to test")
	}
	if verdict.Status == verify.Revoked {
		return 2, errors.New("no PDF written: the grant was revoked, so stop testing")
	}
	checked := !slices.Contains(verdict.Reasons, verify.RevocationUnverified) && !slices.Contains(verdict.Reasons, verify.RevocationUnchecked)
	note := "bundle verified: its signatures and log proofs are good"
	if checked {
		note += ", and the grant was not revoked just now"
	} else {
		note += "; revocation was not checked (" + revocations.problem() + ")"
	}
	keyRevoked := slices.Contains(verdict.Reasons, verify.KeyRevokedAfterIssuance)
	if keyRevoked {
		note += "; WARNING: a key that signed the grant was revoked after the issue, so ask the organisation before you test"
	}
	if verdict.Status == verify.Expired {
		note += "; the window of the grant has already ended"
	}
	printed := tester.Origin()
	if address.Scheme != "https" {
		printed = ""
		note += "; the letter names no server, because this one can only be reached from this computer"
	}
	pdf, err := pdfcarrier.BuildWithServer(ctx, wire, printed, "")
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, pdf, 0o600); err != nil {
		return 2, err
	}
	if !c.json {
		fmt.Fprintln(c.err, note)
	}
	result := map[string]any{"grant_id": b.Grant.GrantID, "bundle_verified": true, "revocation_checked": checked,
		"key_revoked_after_issuance": keyRevoked}
	c.showTester(b.Grant.Tester, own, result)
	return 0, c.output(result, "letter built")
}

func init() {
	const noSecret = " The token is a secret: it is read from its file and never printed."
	const whom = "Standard error gives the fingerprint of the tester key and the tester name in the grant, and says if there was no key of yours to compare with. "
	addHelp(map[string]cmdHelp{
		"tester signup": {
			summary: "Create a tester account on a scopexd server and save its token. It asks the server for a nonce and proves with it that you hold the private key. " +
				"If the key already has an account, you get that one back and all its earlier tokens end. " +
				"To write the request without a connection, use 'scopex tester signup-request'.",
			output: "Final outcome: 'tester account ready' on standard output, then the tester ID, the fingerprint of your key and the end of the token. " +
				"An organisation can allow you by the fingerprint, or give you an invitation code for 'scopex tester join'.\n" +
				"The token is written to -token-file with owner-only permissions and is never printed. scopex-mcp takes the same file as --server-token-file.\n" +
				"Your public key is written beside it, to the same name with .pub added, so that 'scopex tester draft' and 'scopex tester letter' " +
				"can refuse a grant for somebody else. Keep the two files together.\n" +
				"With --json the tester ID, the fingerprint and the end of the token are printed as JSON." + windowsNote,
		},
		"tester join": {
			summary: "Redeem an invitation code, so that you can send drafts to the organisation that made it. A code works once and ends after 7 days." + noSecret,
			output: "Returned value: the organisation ID, complete and alone on one line of standard output. Use it as -org of 'scopex tester draft'.\n" +
				"With --json it is printed as JSON.",
		},
		"tester draft": {
			summary: "Send a draft grant to an organisation that allowed you. The draft is checked here before it is sent, with the rules that the server applies. " +
				"The organisation then reviews and signs it on the server: give it the grant ID." + noSecret,
			output: "Returned value: the grant ID, complete and alone on one line of standard output. The draft as the server stored it is written to -out, " +
				"after a check that it says what you sent and names your key.\n" +
				whom + "It also says how many targets are not under a domain that the organisation proved.\n" +
				"With --json the identifier and the tester are printed as JSON.\n" +
				"Partial result: if the server gave no answer or the file could not be written, the draft may exist already. " +
				"Run the same command again: you get the stored draft and no second one. " +
				"If it was issued in the meantime, revoked or has ended, the command says so and exits with status 2. For a new draft with the same content give another -request-key.",
		},
		"tester status": {
			summary: "Ask the server what became of a draft." + noSecret,
			output: "Final outcome: one word on standard output: pending, issued, revoked or expired. The exit status is 0 for each of them. " +
				"Standard error adds the number of signatures and the times.\n" +
				"This is the word of the server and proves nothing. Before you test, verify the letter for the exact target and activity.\n" +
				"With --json all of it is printed as JSON.",
		},
		"tester letter": {
			summary: "Fetch the bundle of an issued grant, verify it with the log key that you trust, ask whether the grant was revoked and build the PDF letter. " +
				"A bundle that does not verify, a grant for another tester key or a revoked grant gives no letter." + noSecret,
			output: "Final outcome: 'letter built' on standard output. The PDF is written to -out. Standard error says what was checked, " +
				"and warns if a key that signed the grant was revoked later.\n" + whom + "\n" +
				"The letter does not say that a target is in scope. Before you test, run 'scopex pdf verify' for the exact target and activity.\n" +
				"With --json the grant ID, bundle_verified, revocation_checked, key_revoked_after_issuance and the tester are printed as JSON.",
		},
	})
}
