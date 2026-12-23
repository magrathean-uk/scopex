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

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (c *command) grantNew(_ context.Context, args []string) (int, error) {
	f := flags("grant new")
	in := f.String("in", "", "JSON draft `file`. Not allowed with any flag except -out. Its issued_at is kept if it has one; the grant ID and salt are always new.")
	out := f.String("out", "", newFile("canonical grant"))
	org := f.String("org", "", descOrg)
	domains := f.String("domains", "", "Comma-separated verified organisation domains.")
	tester := f.String("tester-name", "", "Tester `name`.")
	testerKey := f.String("tester-key", "", "Tester public key `file`.")
	var targets, exclusions stringsFlag
	f.Var(&targets, "target", "Scope `selector`. Repeatable.")
	f.Var(&exclusions, "exclude", "Excluded `selector`. Repeatable.")
	start := f.String("not-before", "", "Start `time` in RFC 3339.")
	end := f.String("not-after", "", "End `time` in RFC 3339.")
	issued := f.String("issued-at", "", "Issue `time` in RFC 3339. Default: now.")
	activities := f.String("activities", "", "Comma-separated activities.")
	constraints := f.String("constraints", "", "Comma-separated constraint flags. business-hours-only applies every day, including weekends.")
	timezone := f.String("timezone", "", "IANA time zone `name` for business hours.")
	businessStart := f.String("business-start", "", "Local start `time` of business hours, as HH:MM.")
	businessEnd := f.String("business-end", "", "Local end `time` of business hours, as HH:MM.")
	contact := f.String("contact", "", "Emergency contact `details`.")
	notes := f.String("notes", "", "Optional `notes`.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	now := time.Now().UTC()
	var draft grant.Grant
	if *in != "" {
		mixedInputs := false
		f.Visit(func(flag *flag.Flag) {
			if flag.Name != "in" && flag.Name != "out" {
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
	} else {
		key, err := publicEd(*testerKey)
		if err != nil {
			return 2, err
		}
		draft.OrgID, draft.OrgDomains = *org, strings.Split(*domains, ",")
		draft.Tester = grant.Tester{Name: *tester, PublicKey: key}
		draft.NotBefore, err = instant(*start, time.Time{})
		if err != nil {
			return 2, err
		}
		draft.NotAfter, err = instant(*end, time.Time{})
		if err != nil {
			return 2, err
		}
		draft.IssuedAt, err = instant(*issued, now)
		if err != nil {
			return 2, err
		}
		draft.Contact, draft.Notes = *contact, *notes
		for _, target := range targets {
			s, err := grant.ParseSelector(target)
			if err != nil {
				return 2, err
			}
			draft.Targets = append(draft.Targets, grant.Target{Selector: s})
		}
		for _, exclusion := range exclusions {
			s, err := grant.ParseSelector(exclusion)
			if err != nil {
				return 2, err
			}
			draft.Exclusions = append(draft.Exclusions, s)
		}
		if *activities != "" {
			for _, activity := range strings.Split(*activities, ",") {
				draft.Activities = append(draft.Activities, grant.Activity(activity))
			}
		}
		if *constraints != "" {
			for _, constraint := range strings.Split(*constraints, ",") {
				draft.Constraints.Flags = append(draft.Constraints.Flags, grant.ConstraintFlag(constraint))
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
	key := f.String("key", "", descEd25519Key)
	keyID := f.String("key-id", "", "Registered signer key `ID`.")
	out := f.String("out", "", newFile("detached signature"))
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	g, err := loadGrant(*grantPath)
	if err != nil {
		return 2, err
	}
	digest, err := g.Digest()
	if err != nil {
		return 2, err
	}
	private, err := privateEd(*key)
	if err != nil {
		return 2, err
	}
	signature, err := sig.Sign(*keyID, private, digest)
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
	includeEvidence := f.Bool("include-identity-evidence", false, "Put the raw identity evidence from org add into the bundle. "+
		"This discloses it, for example a whole ID token, to everyone who gets the bundle or its PDF. Default: left out.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if !available(*out) {
		return 2, errors.New("choose an unused bundle output path")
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
	private, err := privateBytes(*logKey)
	if err != nil {
		return 2, err
	}
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	policy := sig.WebAuthnPolicy{RPID: *rp, Origins: allowedOrigins}
	var data []byte
	var index int64
	err = db.Update(ctx, func(w store.Writer) error {
		index, err = issueOrReuse(w, g, signatures, policy)
		if err != nil {
			return err
		}
		checkpoint, err := checkpointIn(w, *origin, strings.TrimSpace(string(private)))
		if err != nil {
			return err
		}
		b, err := bundle.FromSnapshot(w, g.GrantID, checkpoint)
		if err != nil {
			return err
		}
		if !*includeEvidence {
			b.IdentityEvidence = nil
		}
		data, err = b.Canonical()
		return err
	})
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, data, 0o600); err != nil {
		return 2, errors.New("grant recorded; rerun grant issue with the same inputs and an unused output path")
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
	grantID := f.String("grant-id", "", "Issued grant `ID`.")
	keyID := f.String("key-id", "", "Active signer key `ID`.")
	keyPath := f.String("key", "", descEd25519Key)
	rawAt := f.String("at", "", descRevokeAt)
	if err := c.parse(f, args); err != nil {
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
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	var index int64
	err = db.Update(ctx, func(w store.Writer) error {
		g, err := w.Grant(*grantID)
		if err != nil {
			return err
		}
		digest, err := tlog.RevocationDigest(g.Entry.OrgID, g.Entry.GrantDigest, at)
		if err != nil {
			return err
		}
		signature, err := sig.Sign(*keyID, private, digest)
		if err != nil {
			return err
		}
		revocation := tlog.Entry{Type: tlog.GrantRevoke, OrgID: g.Entry.OrgID,
			GrantDigest: g.Entry.GrantDigest, RevokedAt: at, RevocationSignature: &signature}
		index, err = w.RevokeGrant(revocation, sig.WebAuthnPolicy{})
		return err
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
		"grant sign": {
			summary: "Sign a canonical grant, writing a detached signature file.",
			output: "Final outcome: 'grant signed' on standard output. The signature is written to -out.\n" +
				"With --json the signer key identifier is printed as JSON.\n" +
				"Standard error warns if the test window has already ended.",
		},
		"grant issue": {
			summary: "Record a signed grant in the log and write its bundle file. A grant whose test " +
				"window has already ended is refused, unless it is already recorded.",
			output: "Final outcome: 'grant issued at leaf N' on standard output, printed only after the " +
				"log entry and the bundle file both exist. " + leafNote + "\n" +
				"Partial result: if the grant is recorded but the bundle file cannot be written, " +
				"standard output stays empty, standard error says 'grant recorded; rerun grant issue with " +
				"the same inputs and an unused output path', and the exit status is 2. Running it again " +
				"with the same inputs reuses the recorded entry.",
		},
		"grant revoke": {
			summary: "Revoke an issued grant, signed by an active signer key. The database must already exist.",
			output:  "Final outcome: 'grant revoked at leaf N' on standard output. " + leafNote,
		},
	})
}
