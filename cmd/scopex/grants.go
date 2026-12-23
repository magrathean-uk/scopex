package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (c *command) grantNew(_ context.Context, args []string) (int, error) {
	f := flags("grant new")
	in := f.String("in", "", "JSON draft `file`, instead of the draft flags. Only -out and -origin may stand beside it. Its issued_at is kept if it has one; the grant ID and salt are always new.")
	out := f.String("out", "", newFile("canonical grant")+" Required.")
	origin := f.String("origin", localOrigin, "Origin of the log that will record the grant. The grant is valid in that log only. Default: "+
		localOrigin+", or the log_origin of the JSON draft.")
	org := f.String("org", "", descOrg)
	domains := f.String("domains", "", "Comma-separated organisation domains, as registered in the log. Required.")
	tester := f.String("tester-name", "", "Tester `name`. Required.")
	testerKey := f.String("tester-key", "", "Tester public key `file`. Required.")
	var targets, exclusions stringsFlag
	f.Var(&targets, "target", "Scope `selector`. Repeatable, at least one is required. "+descSelectors)
	f.Var(&exclusions, "exclude", "Excluded `selector`, in the same forms as -target. Repeatable. An excluded address range does not cover host names that resolve into it.")
	start := f.String("not-before", "", "Start `time` in RFC 3339, for example 2026-12-18T09:30:00Z. Required.")
	end := f.String("not-after", "", "End `time` in RFC 3339, at most 90 days after the start. Required.")
	issued := f.String("issued-at", "", "Issue `time` in RFC 3339. Default: now.")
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
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	now := time.Now().UTC()
	var draft grant.Grant
	if *in != "" {
		mixedInputs, originSet := false, false
		f.Visit(func(flag *flag.Flag) {
			switch flag.Name {
			case "in", "out":
			case "origin":
				originSet = true
			default:
				mixedInputs = true
			}
		})
		if mixedInputs {
			return 2, errors.New("choose a JSON draft or draft flags")
		}
		data, err := readFile(*in, canon.MaxJSONBytes)
		if err != nil {
			return 2, err
		}
		draft, err = grant.DecodeDraft(data)
		if err != nil {
			return 2, err
		}
		if draft.LogOrigin == "" {
			draft.LogOrigin = *origin
		} else if originSet && draft.LogOrigin != *origin {
			return 2, flagError(f, "origin", "differs from the log_origin of the JSON draft")
		}
	} else {
		if err := flagsRequired(f, "org", "domains", "tester-name", "tester-key", "target",
			"not-before", "not-after", "activities", "contact"); err != nil {
			return 2, err
		}
		key, err := publicEd(*testerKey)
		if err != nil {
			return 2, err
		}
		draft.LogOrigin, draft.OrgID, draft.OrgDomains = *origin, *org, strings.Split(*domains, ",")
		draft.Tester = grant.Tester{Name: *tester, PublicKey: key}
		draft.NotBefore, err = instant(*start, time.Time{})
		if err != nil {
			return 2, fmt.Errorf("-not-before: %w", err)
		}
		draft.NotAfter, err = instant(*end, time.Time{})
		if err != nil {
			return 2, fmt.Errorf("-not-after: %w", err)
		}
		draft.IssuedAt, err = instant(*issued, now)
		if err != nil {
			return 2, fmt.Errorf("-issued-at: %w", err)
		}
		draft.Contact, draft.Notes = *contact, *notes
		for i, target := range targets {
			s, err := grant.ParseSelector(target)
			if err != nil {
				return 2, fmt.Errorf("-target number %d: %w", i+1, err)
			}
			draft.Targets = append(draft.Targets, grant.Target{Selector: s})
		}
		for i, exclusion := range exclusions {
			s, err := grant.ParseSelector(exclusion)
			if err != nil {
				return 2, fmt.Errorf("-exclude number %d: %w", i+1, err)
			}
			draft.Exclusions = append(draft.Exclusions, s)
		}
		for _, name := range strings.Split(*activities, ",") {
			activity := grant.Activity(name)
			if !activity.Known() {
				return 2, flagError(f, "activities", "has an unknown activity; accepted are "+joinWords(grant.Activities()))
			}
			draft.Activities = append(draft.Activities, activity)
		}
		if *constraints != "" {
			for _, name := range strings.Split(*constraints, ",") {
				constraint := grant.ConstraintFlag(name)
				if !slices.Contains(grant.ConstraintFlags(), constraint) {
					return 2, flagError(f, "constraints", "has an unknown flag; accepted are "+joinWords(grant.ConstraintFlags()))
				}
				draft.Constraints.Flags = append(draft.Constraints.Flags, constraint)
			}
		}
		if *timezone != "" || *businessStart != "" || *businessEnd != "" {
			draft.Constraints.BusinessHours = &grant.BusinessHours{
				Timezone: *timezone, Start: *businessStart, End: *businessEnd,
			}
		}
	}
	g, err := grant.New(draft, now)
	if err != nil {
		return 2, err
	}
	encoded, err := g.Canonical()
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, encoded, 0o600); err != nil {
		return 2, err
	}
	c.warnEnded(g)
	return 0, c.output(map[string]string{"grant_id": g.GrantID}, g.GrantID)
}

// warnEnded reports a grant that grant issue would refuse, without its times.
func (c *command) warnEnded(g grant.Grant) {
	if !time.Now().Before(g.NotAfter) {
		fmt.Fprintln(c.err, "warning: the test window of this grant has already ended; grant issue will refuse it")
	}
}

func joinWords[T ~string](values []T) string {
	words := make([]string, len(values))
	for i, value := range values {
		words[i] = string(value)
	}
	return strings.Join(words, ", ")
}

const descSelectors = "Forms: *.example.test for one level of subdomains, ok.example.test or domain:ok.example.test for one name, " +
	"192.0.2.0/24 or cidr:192.0.2.0/24 for addresses, https://ok.example.test/api or url:https://ok.example.test/api for a " +
	"URL and everything below it, cloud-account:aws:123456789012 for a cloud account, app:play:com.example.app for an app."

var (
	descActivities = func() string {
		var meanings []string
		for _, activity := range grant.Activities() {
			meanings = append(meanings, string(activity)+": "+strings.TrimSuffix(activity.Meaning(), "."))
		}
		return "Comma-separated activities. Required. An action that two names cover needs both. " + strings.Join(meanings, "; ") + "."
	}()
	descConstraints = "Comma-separated constraint flags: " + joinWords(grant.ConstraintFlags()) + ". Default: none. " +
		string(grant.BusinessHoursOnly) + " needs -timezone, -business-start and -business-end, and applies every day, including weekends."
)

func loadGrant(path string) (grant.Grant, error) {
	data, err := readFile(path, canon.MaxJSONBytes)
	if err != nil {
		return grant.Grant{}, err
	}
	return grant.Decode(data)
}

func (c *command) grantSign(_ context.Context, args []string) (int, error) {
	f := flags("grant sign")
	grantPath := f.String("grant", "", descGrantFile)
	key := f.String("key", "", descEd25519Key+" Required.")
	keyID := f.String("key-id", "", "Registered signer key `ID`. Required.")
	expect := f.String("expect-digest", "", descExpectDigest)
	out := f.String("out", "", newFile("detached signature")+" Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "grant", "key", "key-id"); err != nil {
		return 2, err
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	g, digest, err := loadExpected(f, *grantPath, *expect)
	if err != nil {
		return 2, err
	}
	if err := g.CheckIssuable(); err != nil {
		return 2, fmt.Errorf("this grant cannot be issued, so it is not signed: %w", err)
	}
	// The signer sees what the file says before the key is touched: the file
	// may come from a server or a tester.
	fmt.Fprint(c.err, "Signing this grant:\n"+grantSummary(g, digest))
	private, err := privateEd(*key)
	if err != nil {
		return 2, err
	}
	signature, err := sig.Sign(*keyID, private, sig.GrantPurpose(g.V), digest)
	if err != nil {
		return 2, err
	}
	wire, err := canon.Marshal(signature)
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, wire, 0o600); err != nil {
		return 2, err
	}
	c.warnEnded(g)
	return 0, c.output(map[string]string{"key_id": signature.KeyID}, "grant signed")
}

func readSignatures(paths []string) ([]sig.Envelope, error) {
	if len(paths) == 0 || len(paths) > sig.MaxSignatures {
		return nil, errors.New("specify between one and sixteen detached signatures")
	}
	envelopes := make([]sig.Envelope, 0, len(paths))
	for _, path := range paths {
		wire, err := readFile(path, 16<<10)
		if err != nil {
			return nil, err
		}
		var signature sig.Envelope
		if err := canon.Decode(wire, &signature); err != nil {
			return nil, err
		}
		normal, err := canon.Marshal(signature)
		canonical, parseErr := canon.JSON(wire)
		if err != nil || parseErr != nil || !bytes.Equal(normal, canonical) {
			return nil, errors.New("invalid detached signature encoding")
		}
		envelopes = append(envelopes, signature)
	}
	return envelopes, sig.ValidateSet(envelopes)
}

func (c *command) grantIssue(ctx context.Context, args []string) (int, error) {
	f := flags("grant issue")
	path := f.String("db", localDatabase, descDBExisting)
	grantPath := f.String("grant", "", descGrantFile)
	out := f.String("out", "", newFile("bundle"))
	logKey := f.String("log-key", "", descLogKey)
	origin := f.String("origin", localOrigin, descOrigin)
	rp := f.String("rp-id", "", descRP)
	var allowedOrigins, sigPaths stringsFlag
	f.Var(&allowedOrigins, "allowed-origin", descOrigins)
	f.Var(&sigPaths, "signature", "Detached signature `file`. Repeatable: give one to sixteen.")
	userVerification := f.Bool("require-user-verification", true, descUserVerify)
	includeEvidence := f.Bool("include-identity-evidence", false, "Put the raw identity evidence from org add into the bundle. "+
		"This discloses it, for example a whole ID token, to everyone who gets the bundle or its PDF. Default: left out.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "grant", "log-key"); err != nil {
		return 2, err
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	g, err := loadGrant(*grantPath)
	if err != nil {
		return 2, err
	}
	now := time.Now().UTC()
	if g.IssuedAt.After(now) {
		return 2, errors.New("grant issue time is in the future")
	}
	signatures, err := readSignatures(sigPaths)
	if err != nil {
		return 2, err
	}
	signer, err := logSigner(*logKey, *origin)
	if err != nil {
		return 2, err
	}
	// A version 1 grant names no log. A recorded one can still be given again.
	if g.LogOrigin != "" && g.LogOrigin != signer.Origin() {
		return 2, errors.New("the grant is made for another log than this log key; create and sign a new grant with 'scopex grant new -origin' set to the origin of the log")
	}
	policy := sig.WebAuthnPolicy{RPID: *rp, Origins: allowedOrigins, RequireUserVerification: *userVerification}
	var data []byte
	var index int64
	err = c.appendLog(ctx, *path, store.Existing, func(w store.Writer) (store.Checkpoint, error) {
		none := store.Checkpoint{}
		index, err = issueOrReuse(w, g, signatures, policy)
		if err != nil {
			return none, err
		}
		checkpoint, err := signer.Publish(w, time.Now().UTC())
		if err != nil {
			return none, err
		}
		b, err := evidence.FromSnapshot(w, g.GrantID, checkpoint)
		if err != nil {
			return none, err
		}
		if !*includeEvidence {
			b.IdentityEvidence = nil
		}
		data, err = b.Canonical()
		return checkpoint, err
	})
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, data, 0o600); err != nil {
		return 2, fmt.Errorf("grant recorded; rerun grant issue with the same inputs and an unused output path, in another folder if the cause lasts: %w", err)
	}
	return 0, c.output(map[string]any{"grant_id": g.GrantID, "index": index}, fmt.Sprintf("grant issued at leaf %d", index))
}

func issueOrReuse(w store.Writer, g grant.Grant, signatures []sig.Envelope, policy sig.WebAuthnPolicy) (int64, error) {
	saved, err := w.Grant(g.GrantID)
	if errors.Is(err, store.ErrNotFound) {
		if !time.Now().Before(g.NotAfter) {
			return 0, errors.New("the test window of this grant has already ended; create and sign a new grant")
		}
		return w.IssueGrant(g, signatures, policy)
	}
	if err != nil {
		return 0, err
	}
	digest, err := g.Digest()
	if err != nil || digest != saved.Entry.GrantDigest {
		return 0, store.ErrConflict
	}
	encode := func(set []sig.Envelope) ([]byte, error) {
		sorted := slices.Clone(set)
		slices.SortFunc(sorted, func(a, b sig.Envelope) int { return strings.Compare(a.KeyID, b.KeyID) })
		return canon.Marshal(sorted)
	}
	first, err := encode(signatures)
	if err != nil {
		return 0, err
	}
	second, err := encode(saved.Signatures)
	if err != nil || !bytes.Equal(first, second) {
		return 0, store.ErrConflict
	}
	return saved.Index, nil
}

func (c *command) grantRevoke(ctx context.Context, args []string) (int, error) {
	f := flags("grant revoke")
	path := f.String("db", localDatabase, descDBExisting)
	grantID := f.String("grant-id", "", "Issued grant `ID`. Required.")
	signaturePath := f.String("signature", "", "Signed revocation `file` from grant sign-revocation. It holds the time and the key ID, so the signer's key need not be here. Use this, or -key and -key-id.")
	keyID := f.String("key-id", "", "Active signer key `ID`. Only with -key.")
	keyPath := f.String("key", "", descEd25519Key+" Use this or -signature.")
	rawAt := f.String("at", "", descRevokeAt+" Only with -key.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "grant-id"); err != nil {
		return 2, err
	}
	// revocation makes the log entry for the recorded grant.
	var revocation func(issued tlog.Entry) (tlog.Entry, error)
	if *signaturePath != "" {
		if *keyID != "" || *keyPath != "" || *rawAt != "" {
			return 2, flagError(f, "signature", "replaces -key, -key-id and -at")
		}
		signed, err := readRevocation(*signaturePath)
		if err != nil {
			return 2, err
		}
		revocation = func(issued tlog.Entry) (tlog.Entry, error) {
			if signed.OrgID != issued.OrgID || signed.GrantDigest != issued.GrantDigest {
				return tlog.Entry{}, errors.New("the signed revocation is for another grant than -grant-id")
			}
			return signed, nil
		}
	} else {
		if err := flagsRequired(f, "key", "key-id"); err != nil {
			return 2, err
		}
		at, err := eventTime(*rawAt)
		if err != nil {
			return 2, err
		}
		private, err := privateEd(*keyPath)
		if err != nil {
			return 2, err
		}
		revocation = func(issued tlog.Entry) (tlog.Entry, error) {
			return signRevocation(*keyID, private, issued.OrgID, issued.GrantDigest, at)
		}
	}
	var index int64
	err := c.appendLog(ctx, *path, store.Existing, func(w store.Writer) (store.Checkpoint, error) {
		none := store.Checkpoint{}
		g, err := w.Grant(*grantID)
		if err != nil {
			return none, err
		}
		entry, err := revocation(g.Entry)
		if err != nil {
			return none, err
		}
		index, err = w.RevokeGrant(entry, sig.WebAuthnPolicy{})
		return none, err
	})
	if err != nil {
		return 2, err
	}
	return 0, c.output(resultIndex(index), fmt.Sprintf("grant revoked at leaf %d", index))
}

func init() {
	addHelp(map[string]cmdHelp{
		"grant new": {
			summary: "Create a canonical grant file, either from draft flags or from a JSON draft. " +
				"Business hours apply every day, including weekends.",
			output: "Returned value: the grant identifier, complete and alone on one line of standard output. " +
				"It is not a status message, so a script can capture it. The grant itself is written to -out.\n" +
				"With --json the identifier is printed as JSON.\n" +
				"Standard error warns if the test window has already ended.",
		},
		"grant show": {
			summary: "Show what a canonical grant says, for review before signing. Nothing is signed or checked against a log.",
			output: "The summary and the digest, on standard output. Text that the tester or the drafter wrote is marked as " +
				"unchecked. Control characters and invisible characters appear as [U+XXXX].\n" +
				"With --json the same facts are printed as JSON, with that text unchanged under untrusted_text.\n" +
				"Standard error says if the grant can no longer be signed or if its test window has ended.",
		},
		"grant sign": {
			summary: "Sign a canonical grant, writing a detached signature file. Read the summary: it shows what you sign. " +
				"To read it first, use 'scopex grant show' and pass the digest from there with -expect-digest.",
			output: "Final outcome: 'grant signed' on standard output. The signature is written to -out.\n" +
				"Before it signs, the command prints a summary of the grant on standard error, as grant show does.\n" +
				"With --json the signer key identifier is printed as JSON.\n" +
				"Standard error warns if the test window has already ended.",
		},
		"grant issue": {
			summary: "Record a signed grant in the log and write its bundle file. A grant whose test " +
				"window has already ended is refused, unless it is already recorded." + oneWriter,
			output: "Final outcome: 'grant issued at leaf N' on standard output, printed only after the " +
				"log entry and the bundle file both exist. " + leafNote + "\n" +
				"Partial result: if the grant is recorded but the bundle file cannot be written, " +
				"standard output stays empty, standard error says 'grant recorded; rerun grant issue with " +
				"the same inputs and an unused output path', and the exit status is 2. Running it again " +
				"with the same inputs reuses the recorded entry.",
		},
		"grant revoke": {
			summary: "Revoke an issued grant, signed by an active signer key. Sign here with -key, or bring the file " +
				"that the signer made elsewhere with 'scopex grant sign-revocation'. The database must already exist." + oneWriter,
			output: "Final outcome: 'grant revoked at leaf N' on standard output. " + leafNote + uncovered,
		},
		"grant sign-revocation": {
			summary: "Sign the revocation of a grant without the log. The command works out what it signs from your copy " +
				"of the grant. With -options it answers scopexd, and refuses a challenge that does not belong to this grant.",
			output: "Final outcome: 'revocation signed' on standard output. Without -options, -out gets a file for " +
				"'scopex grant revoke -signature'. With -options it gets the JSON body for the server's revoke route.\n" +
				"Standard error names the grant and the revocation time before signing. The grant stays valid until " +
				"the revocation is in the log.",
		},
	})
}
