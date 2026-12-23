package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"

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

// dnsResolver answers -dns-check. Tests replace it.
var dnsResolver verify.TXTResolver = net.DefaultResolver

// verifyFlags are the verification flags of bundle verify and pdf verify. The
// two commands differ only in how they read the bundle.
type verifyFlags struct {
	set                          *flag.FlagSet
	target, at, activity         *string
	testerKey                    *string
	logPublicKey, origin         *string
	db, logKey                   *string
	rpID                         *string
	origins                      stringsFlag
	maxAge                       *time.Duration
	minimum                      *int
	strong, requireTester        *bool
	dnsCheck, requireIndependent *bool
}

func newVerifyFlags(f *flag.FlagSet) *verifyFlags {
	v := &verifyFlags{
		set:                f,
		target:             f.String("target", "", descTarget),
		at:                 f.String("at", "", descEvalTime),
		activity:           f.String("activity", "", descActivity),
		testerKey:          f.String("tester-key", "", "Private Ed25519 tester key `file`, used to prove the tester holds the key. Default: no proof."),
		logPublicKey:       f.String("log-public-key", "", descLogPublic),
		origin:             f.String("origin", "", descPinnedOrig),
		db:                 f.String("db", "", "SQLite database `file` for live revocation checks. Default: none, so no live check."),
		logKey:             f.String("log-key", "", "Private signed-note log key `file` that signs live revocation status. Needs -db."),
		rpID:               f.String("rp-id", "", descRP),
		maxAge:             f.Duration("max-checkpoint-age", 0, descMaxAge),
		minimum:            f.Int("minimum-signers", 0, descMinSigners),
		strong:             f.Bool("require-strong-signers", false, descStrong),
		requireTester:      f.Bool("require-tester", false, "Require proof that the tester holds the tester key (-tester-key)."),
		dnsCheck:           f.Bool("dns-check", false, descDNS),
		requireIndependent: f.Bool("require-independent-identity", false, descIndep),
	}
	f.Var(&v.origins, "allowed-origin", descOrigins)
	return v
}

// check reports usage errors before anything is read. The input flag of the
// command is not a verification flag and keeps its own error.
func (v *verifyFlags) check(input string) error {
	if err := refuseEmpty(v.set, input); err != nil {
		return err
	}
	switch {
	case *v.target == "":
		return flagError(v.set, "target", "is required")
	case *v.minimum < 0 || *v.minimum > sig.MaxSignatures:
		return flagError(v.set, "minimum-signers", fmt.Sprintf("must be between 0 and %d", sig.MaxSignatures))
	case *v.maxAge < 0:
		return flagError(v.set, "max-checkpoint-age", "must not be negative")
	case *v.logKey != "" && *v.db == "":
		return errors.New("--log-key requires --db")
	}
	return nil
}

// policy builds the verification policy and the optional tester proof. The
// caller runs the returned close function after verification.
func (v *verifyFlags) policy(ctx context.Context) (verify.Policy, *verify.TesterProof, func(), error) {
	none := func() {}
	policy := verify.Policy{LogOrigin: *v.origin, MaxCheckpointAge: *v.maxAge, MinimumSigners: *v.minimum,
		RequireStrongSigners: *v.strong, RequireTester: *v.requireTester,
		WebAuthn:                   sig.WebAuthnPolicy{RPID: *v.rpID, Origins: v.origins},
		Activity:                   grant.Activity(*v.activity),
		RequireIndependentIdentity: *v.requireIndependent || *v.dnsCheck}
	if *v.dnsCheck {
		policy.KeyIdentity = verify.DNSIdentity{Resolver: dnsResolver, Timeout: verify.DefaultDNSTimeout}
	}
	if *v.logPublicKey != "" {
		key, name, err := logTrust(*v.logPublicKey, *v.origin)
		if err != nil {
			return policy, nil, none, err
		}
		policy.LogVerifierKey, policy.LogOrigin = key, name
	}
	var proof *verify.TesterProof
	if *v.testerKey != "" {
		key, err := privateEd(*v.testerKey)
		if err != nil {
			return policy, nil, none, err
		}
		nonce, err := verify.NewTesterNonce()
		if err != nil {
			return policy, nil, none, err
		}
		proof = &verify.TesterProof{ExpectedNonce: nonce, Signature: ed25519.Sign(key, verify.TesterMessage(nonce))}
	}
	if *v.db == "" {
		return policy, proof, none, nil
	}
	var logKey []byte
	if *v.logKey != "" {
		var err error
		logKey, err = privateBytes(*v.logKey)
		if err != nil {
			return policy, nil, none, err
		}
	}
	db, err := openExisting(ctx, *v.db)
	if err != nil {
		return policy, nil, none, err
	}
	if *v.logKey != "" {
		policy.RevocationStatus = verify.StoreRevocations{Store: db, LogOrigin: policy.LogOrigin,
			LogSignerKey: strings.TrimSpace(string(logKey))}
	} else {
		live := dbRevocations{db}
		policy.Revocations, policy.KeyRevocations = live, live
	}
	return policy, proof, func() { db.Close() }, nil
}

// logTrust reads a pinned log key file and returns the key with the origin to
// expect: the name of the key, which an explicit origin must equal. An
// unusable key is an error here, so that it is not taken for bad evidence.
func logTrust(path, origin string) (key, name string, err error) {
	raw, err := readFile(path, 512)
	if err != nil {
		return "", "", err
	}
	bad := errors.New("the --log-public-key file does not hold a usable log public key")
	key = strings.TrimSpace(string(raw))
	verifier, err := note.NewVerifier(key)
	if err != nil {
		return "", "", bad
	}
	name = verifier.Name()
	parts := strings.SplitN(key, "+", 3)
	if len(parts) != 3 || len(name) > 253 || !grant.ValidText(name, 253, false) {
		return "", "", bad
	}
	public, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(public) != 1+ed25519.PublicKeySize || public[0] != 1 ||
		base64.StdEncoding.EncodeToString(public) != parts[2] || !sig.ValidEd25519PublicKey(public[1:]) {
		return "", "", bad
	}
	if origin != "" && origin != name {
		return "", "", errors.New("--origin differs from the name of the key in the --log-public-key file")
	}
	return key, name, nil
}

func (c *command) bundleVerify(ctx context.Context, args []string) (int, error) {
	f := flags("bundle verify")
	path := f.String("bundle", "", "Bundle `file`.")
	v := newVerifyFlags(f)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := v.check("bundle"); err != nil {
		return 2, err
	}
	wire, err := readFile(*path, canon.MaxJSONBytes)
	if err != nil {
		return 2, err
	}
	return c.verifyWire(ctx, wire, v)
}

func (c *command) verifyWire(ctx context.Context, wire []byte, v *verifyFlags) (int, error) {
	at, err := instant(*v.at, time.Now())
	if err != nil {
		return 2, err
	}
	policy, proof, closePolicy, err := v.policy(ctx)
	if err != nil {
		return 2, err
	}
	defer closePolicy()
	verdict := verify.VerifyBytes(ctx, wire, *v.target, at, policy, proof)
	if err := c.output(verdict, string(verdict.Status)); err != nil {
		return 2, err
	}
	if !c.json && len(verdict.Reasons) != 0 {
		codes := make([]string, 0, len(verdict.Reasons))
		for _, reason := range verdict.Reasons {
			codes = append(codes, string(reason))
		}
		fmt.Fprintln(c.err, "reason codes: "+strings.Join(codes, ", "))
	}
	if verdict.Status != verify.Valid {
		return 1, nil
	}
	return 0, nil
}

func init() {
	addHelp(map[string]cmdHelp{
		"bundle verify": {
			summary: "Verify a grant bundle and report whether it authorises a target and activity.",
			output:  fmt.Sprintf(verifyOutput, verdictWords),
		},
	})
}
