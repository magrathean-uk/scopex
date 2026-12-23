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

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/logsign"
	"github.com/magrathean-uk/scopex/internal/remote"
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

// revocationTimeout bounds the whole question to the server.
const revocationTimeout = 10 * time.Second

// serverRevocations asks a server for the signed status and keeps the failure,
// because the verdict says only that revocation was not checked.
type serverRevocations struct {
	client *remote.Client
	err    error
}

func (s *serverRevocations) LookupRevocations(ctx context.Context, q verify.RevocationQuery) (verify.RevocationStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, revocationTimeout)
	defer cancel()
	status, err := s.client.LookupRevocations(ctx, q)
	s.err = err
	return status, err
}

func (s *serverRevocations) problem() string {
	switch {
	case s.err == nil:
		return "the server's answer did not verify"
	case errors.Is(s.err, remote.ErrUnreachable):
		return "the server could not be reached"
	case errors.Is(s.err, remote.ErrRateLimited):
		return "the server is refusing questions for now, try again later"
	case errors.Is(s.err, remote.ErrRefused):
		return "the server refused the question"
	case errors.Is(s.err, remote.ErrInvalidAnswer):
		return "the server's answer was not usable"
	}
	return "the question to the server failed"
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
	db, logKey, serverURL        *string
	rpID                         *string
	origins, witnessKeys         stringsFlag
	witnessQuorum                *int
	userVerification             *bool
	maxAge                       *time.Duration
	minimum                      *int
	strong, requireTester        *bool
	dnsCheck, requireIndependent *bool
	server                       *serverRevocations // Set by check.
}

const (
	descVerifyDB     = "SQLite log database `file` for revocation checks. Default: none. Not with -server-url."
	descVerifyLogKey = "Private signed-note log key `file` that signs the revocation status from -db, for the operator of the log. Needs -db and -log-public-key."
	descVerifyServer = "Origin `URL` of the scopexd server to ask for the signed revocation status, for example https://scopex.example.test. " +
		"The log key checks the answer. Default: none, so revocation is not checked."
	descVerifyWitness = "Trusted C2SP witness verifier `key` that must have cosigned the checkpoint of the bundle. Repeatable. Default: none, so witnesses are not checked."
	descVerifyQuorum  = "Number of witnesses that must have cosigned. Default: every -witness-key given."
	descVerifyPasskey = "Refuse a passkey signature made without a PIN or biometric check. On unless you give -require-user-verification=false."
)

func newVerifyFlags(f *flag.FlagSet) *verifyFlags {
	v := &verifyFlags{
		set:                f,
		target:             f.String("target", "", descTarget),
		at:                 f.String("at", "", descEvalTime),
		activity:           f.String("activity", "", descActivity),
		testerKey:          f.String("tester-key", "", "Private Ed25519 tester key `file`, used to prove the tester holds the key. Default: no proof."),
		logPublicKey:       f.String("log-public-key", "", descLogPublic),
		origin:             f.String("origin", "", descPinnedOrig),
		db:                 f.String("db", "", descVerifyDB),
		logKey:             f.String("log-key", "", descVerifyLogKey),
		serverURL:          f.String("server-url", "", descVerifyServer),
		witnessQuorum:      f.Int("witness-quorum", 0, descVerifyQuorum),
		userVerification:   f.Bool("require-user-verification", true, descVerifyPasskey),
		rpID:               f.String("rp-id", "", descRP),
		maxAge:             f.Duration("max-checkpoint-age", 0, descMaxAge),
		minimum:            f.Int("minimum-signers", 0, descMinSigners),
		strong:             f.Bool("require-strong-signers", false, descStrong),
		requireTester:      f.Bool("require-tester", false, "Require proof that the tester holds the tester key (-tester-key)."),
		dnsCheck:           f.Bool("dns-check", false, descDNS),
		requireIndependent: f.Bool("require-independent-identity", false, descIndep),
	}
	f.Var(&v.origins, "allowed-origin", descOrigins)
	f.Var(&v.witnessKeys, "witness-key", descVerifyWitness)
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
	case *v.logKey != "" && *v.logPublicKey == "":
		return errors.New("--log-key requires --log-public-key")
	case *v.serverURL != "" && *v.db != "":
		return errors.New("use --server-url or --db, not both")
	case *v.witnessQuorum < 0 || *v.witnessQuorum > len(v.witnessKeys):
		return flagError(v.set, "witness-quorum", "must be between 1 and the number of -witness-key flags")
	}
	for _, key := range v.witnessKeys {
		if strings.Count(key, "+") < 2 {
			return flagError(v.set, "witness-key", "must be the text of a witness verifier key: NAME+ID+KEY")
		}
	}
	if *v.serverURL != "" {
		client, err := parseServerURL(v.set, *v.serverURL)
		if err != nil {
			return err
		}
		v.server = &serverRevocations{client: client}
	}
	return nil
}

func parseServerURL(f *flag.FlagSet, raw string) (*remote.Client, error) {
	client, err := remote.New(raw)
	if err != nil {
		return nil, flagError(f, "server-url", "must be an HTTPS origin without a path, for example https://scopex.example.test")
	}
	return client, nil
}

// policy builds the verification policy and the optional tester proof for the
// bundle in wire. The caller runs the returned close function after verification.
func (v *verifyFlags) policy(ctx context.Context, wire []byte) (verify.Policy, *verify.TesterProof, func(), error) {
	none := func() {}
	policy := verify.Policy{LogOrigin: *v.origin, MaxCheckpointAge: *v.maxAge, MinimumSigners: *v.minimum,
		RequireStrongSigners: *v.strong, RequireTester: *v.requireTester,
		WebAuthn:                   sig.WebAuthnPolicy{RPID: *v.rpID, Origins: v.origins, RequireUserVerification: *v.userVerification},
		Activity:                   grant.Activity(*v.activity),
		RequireIndependentIdentity: *v.requireIndependent || *v.dnsCheck}
	if *v.dnsCheck {
		policy.KeyIdentity = verify.DNSIdentity{Resolver: dnsResolver, Timeout: verify.DefaultDNSTimeout}
	}
	if len(v.witnessKeys) != 0 {
		quorum := *v.witnessQuorum
		if quorum == 0 {
			quorum = len(v.witnessKeys)
		}
		policy.Witnesses = cosign.Policy{Keys: v.witnessKeys, Require: quorum}
	}
	if v.server != nil {
		policy.RevocationStatus = v.server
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
		if proof, err = localProof(key, wire, *v.target); err != nil {
			return policy, nil, none, err
		}
	}
	if *v.db == "" {
		return policy, proof, none, nil
	}
	var signer *logsign.Signer
	if *v.logKey != "" {
		key, err := privateBytes(*v.logKey)
		if err != nil {
			return policy, nil, none, err
		}
		signer, err = logsign.New(policy.LogOrigin, strings.TrimSpace(string(key)))
		if err != nil {
			return policy, nil, none, errors.New("the --log-key file does not hold a usable private key for the log of --log-public-key")
		}
	}
	db, err := openExisting(ctx, *v.db)
	if err != nil {
		return policy, nil, none, err
	}
	if signer != nil {
		// A revocation that no checkpoint covers cannot be shown. Say so here,
		// or the verdict would only call the revocation unverified.
		// An older copy of the database can lack a revocation without showing it,
		// so it is refused as for a write. This check comes first: it reads its
		// record before the snapshot of the log exists, so a log that scopexd
		// continues meanwhile is never taken for an older one.
		err := db.View(ctx, func(r store.Reader) error {
			if err := logsign.HighWaterFor(*v.db).Check(r, signer.Origin()); err != nil {
				return err
			}
			_, err := signer.CheckHead(r)
			return err
		})
		if errors.Is(err, store.ErrNotFound) {
			err = errors.New("the log in --db has no checkpoint; run 'scopex log checkpoint' first")
		}
		if err != nil {
			db.Close()
			return policy, nil, none, err
		}
		policy.RevocationStatus = evidence.Revocations{Store: db, Signer: signer, Now: time.Now}
	} else {
		live := dbRevocations{db}
		policy.Revocations, policy.KeyRevocations = live, live
	}
	return policy, proof, func() { db.Close() }, nil
}

// localProof makes the tester proof that this same process then checks. A
// bundle that does not decode gets none: the verdict on it is invalid anyway.
func localProof(key ed25519.PrivateKey, wire []byte, target string) (*verify.TesterProof, error) {
	b, err := bundle.Decode(wire)
	if err != nil {
		return nil, nil
	}
	digest, err := b.Grant.Digest()
	if err != nil {
		return nil, nil
	}
	nonce, err := verify.NewTesterNonce()
	if err != nil {
		return nil, err
	}
	return &verify.TesterProof{ExpectedNonce: nonce, Audience: verify.LocalAudience,
		Signature: ed25519.Sign(key, verify.TesterMessage(nonce, verify.LocalAudience, digest, target))}, nil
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
	policy, proof, closePolicy, err := v.policy(ctx, wire)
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
		line := "reason codes: " + strings.Join(codes, ", ")
		if skipped := v.unchecked(verdict); len(skipped) != 0 {
			line += "; not checked: " + strings.Join(skipped, ", ")
		}
		fmt.Fprintln(c.err, line)
	}
	if verdict.Status != verify.Valid {
		return 1, nil
	}
	return 0, nil
}

// unchecked names in words the checks that did not run, or not in full.
func (v *verifyFlags) unchecked(verdict verify.Verdict) []string {
	var names []string
	for _, reason := range verdict.Reasons {
		switch reason {
		case verify.RevocationUnchecked:
			names = append(names, "revocation")
		case verify.RevocationUnverified:
			switch {
			case verdict.Status == verify.Revoked:
				// The revocation itself is proved or recorded. Only the rest is open.
			case v.server != nil:
				names = append(names, "revocation ("+v.server.problem()+")")
			case *v.logKey == "":
				names = append(names, "revocation (the database gives no signed answer without -log-key)")
			default:
				names = append(names, "revocation (the database gave no usable signed answer)")
			}
		case verify.TesterUnbound:
			names = append(names, "tester")
		case "activity_unchecked":
			names = append(names, "activity")
		case "witness_unchecked":
			names = append(names, "witnesses")
		case "identity_lookup_failed":
			names = append(names, "signing keys in DNS (a lookup failed)")
		}
	}
	return names
}

const verifyResult = "Final outcome: one result word on standard output, " +
	"spelled exactly as one of these: %s.\n" +
	"The exit status is 0 for valid only. It is 1 for every other result word, " +
	"including valid-with-warnings. Status 2 means the check could not run " +
	"(for example an unreadable file or a bad flag): the reason is on standard error " +
	"and nothing is printed on standard output.\n" +
	"Valid needs a revocation check: -server-url, or -db with -log-key for the operator of the log. " +
	"Without one the best result is valid-with-warnings with the reason revocation_unchecked, " +
	"and the check fails once the checkpoint is older than -max-checkpoint-age.\n" +
	"Without --json one line on standard error gives the verdict's reason codes, if there are any, " +
	"and then names the checks that did not run: revocation, tester, activity or witnesses. " +
	"Read it for valid too: tester means that nobody proved to hold the tester key, and activity " +
	"that the result covers the target only.\n" +
	"With --json the whole verdict is printed, with reasons and warnings, instead of the word alone."

func init() {
	addHelp(map[string]cmdHelp{
		"bundle verify": {
			summary: "Verify a grant bundle and report whether it authorises a target and activity.",
			output:  fmt.Sprintf(verifyResult, verdictWords),
		},
	})
}
