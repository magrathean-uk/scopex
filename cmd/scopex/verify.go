package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// dbRevocations is the unsigned local status source used when no log key is
// given. It can deny but only yields revocation_unverified warnings otherwise.
type dbRevocations struct{ store.Store }

func (s dbRevocations) GrantRevokedAt(ctx context.Context, org string, digest canon.Digest) (time.Time, error) {
	var at time.Time
	err := s.View(ctx, func(r store.Reader) error {
		g, err := r.GrantByDigest(org, digest)
		if err == nil && g.Revocation != nil {
			at = g.Revocation.Entry.RevokedAt
		}
		return err
	})
	return at, err
}

func (s dbRevocations) KeyRevokedAt(ctx context.Context, org, id string) (time.Time, error) {
	var at time.Time
	err := s.View(ctx, func(r store.Reader) error {
		key, err := r.Key(org, id)
		if err == nil && key.Revocation != nil {
			at = key.Revocation.Entry.RevokedAt
		}
		return err
	})
	return at, err
}

func (c *command) bundleVerify(ctx context.Context, args []string) (int, error) {
	f := flags("bundle verify")
	path := f.String("bundle", "", "Bundle `file`.")
	target := f.String("target", "", descTarget)
	rawAt := f.String("at", "", descEvalTime)
	tester := f.String("tester-key", "", "Private Ed25519 tester key `file`, used to prove the tester holds the key. Default: no proof.")
	public := f.String("log-public-key", "", descLogPublic)
	origin := f.String("origin", localOrigin, descExpectOrig)
	dbPath := f.String("db", "", "SQLite database `file` for live revocation checks. Default: none, so no live check.")
	logKey := f.String("log-key", "", "Private signed-note log key `file` that signs live revocation status. Needs -db.")
	age := f.Duration("max-checkpoint-age", 0, descMaxAge)
	minimum := f.Int("minimum-signers", 0, descMinSigners)
	strong := f.Bool("require-strong-signers", false, descStrong)
	requireTester := f.Bool("require-tester", false, "Require proof that the tester holds the tester key (-tester-key).")
	rp := f.String("rp-id", "", descRP)
	var origins stringsFlag
	f.Var(&origins, "allowed-origin", descOrigins)
	activity := f.String("activity", "", descActivity)
	dnsCheck := f.Bool("dns-check", false, descDNS)
	independent := f.Bool("require-independent-identity", false, descIndep)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if *logKey != "" && *dbPath == "" {
		return 2, errors.New("--log-key requires --db")
	}
	wire, err := readFile(*path, canon.MaxJSONBytes)
	if err != nil {
		return 2, err
	}
	at, err := instant(*rawAt, time.Now())
	if err != nil {
		return 2, err
	}
	policy := verify.Policy{LogOrigin: *origin, MaxCheckpointAge: *age, MinimumSigners: *minimum,
		RequireStrongSigners: *strong, RequireTester: *requireTester,
		WebAuthn: sig.WebAuthnPolicy{RPID: *rp, Origins: origins}}
	if *public != "" {
		trust, err := readFile(*public, 512)
		if err != nil {
			return 2, err
		}
		policy.LogVerifierKey = strings.TrimSpace(string(trust))
	}
	if *dbPath != "" {
		db, err := openExisting(ctx, *dbPath)
		if err != nil {
			return 2, err
		}
		defer db.Close()
		if *logKey != "" {
			private, err := privateBytes(*logKey)
			if err != nil {
				return 2, err
			}
			policy.RevocationStatus = verify.StoreRevocations{Store: db, LogOrigin: *origin,
				LogSignerKey: strings.TrimSpace(string(private))}
		} else {
			live := dbRevocations{db}
			policy.Revocations, policy.KeyRevocations = live, live
		}
	}
	policy.RequireIndependentIdentity = *independent
	policy.Activity = grant.Activity(*activity)
	if *dnsCheck {
		policy.KeyIdentity = verify.DNSIdentity{Resolver: net.DefaultResolver}
	}
	var proof *verify.TesterProof
	if *tester != "" {
		key, err := privateEd(*tester)
		if err != nil {
			return 2, err
		}
		nonce, err := verify.NewTesterNonce()
		if err != nil {
			return 2, err
		}
		proof = &verify.TesterProof{ExpectedNonce: nonce, Signature: ed25519.Sign(key, verify.TesterMessage(nonce))}
	}
	verdict := verify.VerifyBytes(ctx, wire, *target, at, policy, proof)
	if err := c.output(verdict, string(verdict.Status)); err != nil {
		return 2, err
	}
	if verdict.Status != verify.Valid {
		return 1, nil
	}
	return 0, nil
}
