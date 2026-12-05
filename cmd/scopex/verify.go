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
	path := f.String("bundle", "", "bundle file")
	target := f.String("target", "", "concrete target to check")
	rawAt := f.String("at", "", "evaluation time in RFC 3339 (default now)")
	tester := f.String("tester-key", "", "optional private Ed25519 tester key")
	public := f.String("log-public-key", "", "trusted signed-note public key file")
	origin := f.String("origin", localOrigin, "expected log origin")
	dbPath := f.String("db", "", "optional live revocation database")
	logKey := f.String("log-key", "", "optional private log key for signing live revocation status with --db")
	age := f.Duration("max-checkpoint-age", 0, "maximum offline checkpoint age (default 24h)")
	minimum := f.Int("minimum-signers", 0, "required number of distinct signers (default 1)")
	strong := f.Bool("require-strong-signers", false, "require enough admin or domain-control signers")
	requireTester := f.Bool("require-tester", false, "require proof of tester key possession")
	rp := f.String("rp-id", "", "trusted WebAuthn relying party ID")
	var origins stringsFlag
	f.Var(&origins, "allowed-origin", "trusted WebAuthn origin, repeatable")
	activity := f.String("activity", "", "optional activity to check against the grant (for example recon or dos)")
	dnsCheck := f.Bool("dns-check", false, "check each signing key live in _scopex.<org domain> TXT records")
	independent := f.Bool("require-independent-identity", false, "warn when only the log operator vouches for the signers")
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
