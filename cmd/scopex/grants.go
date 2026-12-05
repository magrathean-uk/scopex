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
	in := f.String("in", "", "JSON draft file")
	out := f.String("out", "", "new canonical grant file")
	org := f.String("org", "", "organisation identifier")
	domains := f.String("domains", "", "comma-separated verified organisation domains")
	tester := f.String("tester-name", "", "tester name")
	testerKey := f.String("tester-key", "", "tester public key file")
	var targets, exclusions stringsFlag
	f.Var(&targets, "target", "scope selector, repeatable")
	f.Var(&exclusions, "exclude", "excluded selector, repeatable")
	start := f.String("not-before", "", "start time in RFC 3339")
	end := f.String("not-after", "", "end time in RFC 3339")
	issued := f.String("issued-at", "", "issue time in RFC 3339 (default now)")
	activities := f.String("activities", "", "comma-separated activity enums")
	constraints := f.String("constraints", "", "comma-separated constraint flags")
	timezone := f.String("timezone", "", "IANA timezone for business-hours-only")
	businessStart := f.String("business-start", "", "local start, HH:MM")
	businessEnd := f.String("business-end", "", "local end, HH:MM")
	contact := f.String("contact", "", "emergency contact")
	notes := f.String("notes", "", "optional notes")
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
	return 0, c.output(map[string]string{"grant_id": g.GrantID}, g.GrantID)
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
	grantPath := f.String("grant", "", "canonical grant file")
	key := f.String("key", "", "private Ed25519 signer key file")
	keyID := f.String("key-id", "", "registered signer key identifier")
	out := f.String("out", "", "new detached signature file")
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
	path := f.String("db", localDatabase, "SQLite database file")
	grantPath := f.String("grant", "", "canonical grant file")
	out := f.String("out", "", "new bundle file")
	logKey := f.String("log-key", "", "private signed-note log key file")
	origin := f.String("origin", localOrigin, "log origin")
	rp := f.String("rp-id", "", "trusted WebAuthn relying party ID")
	var allowedOrigins, sigPaths stringsFlag
	f.Var(&allowedOrigins, "allowed-origin", "trusted WebAuthn origin, repeatable")
	f.Var(&sigPaths, "signature", "detached signature file, repeatable")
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
	path := f.String("db", localDatabase, "SQLite database file")
	grantID := f.String("grant-id", "", "issued grant identifier")
	keyID := f.String("key-id", "", "active signer key identifier")
	keyPath := f.String("key", "", "private Ed25519 signer key file")
	rawAt := f.String("at", "", "revocation time in RFC 3339 (default now)")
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
