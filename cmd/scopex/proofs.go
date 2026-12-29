package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// This file signs what a server or a verifier asks a key holder to sign. The
// server's answer supplies random values only. What the signature is about
// comes from the user's own files and flags, so that the server cannot choose it.

// answer is a JSON object from a server. Members that this version does not
// know are ignored, so that a newer server can add some.
type answer map[string]jsontext.Value

func readAnswer(path string) (answer, error) {
	raw, err := readFile(path, 64<<10)
	if err != nil {
		return nil, err
	}
	var a answer
	if canon.Decode(raw, &a) != nil || a == nil {
		return nil, errors.New("the file with the server's answer does not hold a JSON object")
	}
	return a, nil
}

func (a answer) field(name string, dst any) error {
	raw, ok := a[name]
	if !ok || raw.Kind() == 'n' || canon.Decode(raw, dst) != nil {
		return fmt.Errorf("the server's answer has no usable %s; save the whole answer and check that it is not an error", name)
	}
	return nil
}

// challenge reads a random value. The bounds only catch a wrong file.
func (a answer) challenge(name string) ([]byte, error) {
	var value []byte
	if err := a.field(name, &value); err != nil {
		return nil, err
	}
	if len(value) < 16 || len(value) > 64 {
		return nil, fmt.Errorf("the server's answer has a %s of the wrong length", name)
	}
	return value, nil
}

// serverOrigin checks the origin that the user typed. It is part of the signed
// message, so it must be spelled exactly as the server spells its own.
func serverOrigin(f *flag.FlagSet, name, origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.String() != origin || origin != strings.ToLower(origin) ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.HasSuffix(u.Hostname(), ".") {
		return flagError(f, name, "must be an origin such as https://scopex.example.test, in lower case and without a path")
	}
	address, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || (err == nil && address.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return flagError(f, name, "must use https, or http on this computer only")
	}
	return nil
}

// signRevocation makes the complete, signed log entry for a revocation.
func signRevocation(keyID string, private ed25519.PrivateKey, org string, grantDigest canon.Digest, at time.Time) (tlog.Entry, error) {
	digest, err := tlog.RevocationDigest(org, grantDigest, at)
	if err != nil {
		return tlog.Entry{}, err
	}
	signature, err := sig.Sign(keyID, private, sig.PurposeRevocation, digest)
	if err != nil {
		return tlog.Entry{}, err
	}
	return tlog.Entry{Type: tlog.GrantRevoke, OrgID: org, GrantDigest: grantDigest,
		RevokedAt: at, RevocationSignature: &signature}, nil
}

// readRevocation reads a file from grant sign-revocation. It is the log entry
// itself, which holds nothing private.
func readRevocation(path string) (tlog.Entry, error) {
	raw, err := readFile(path, 16<<10)
	if err != nil {
		return tlog.Entry{}, err
	}
	entry, err := tlog.DecodeEntry(raw)
	if err != nil || entry.Type != tlog.GrantRevoke {
		return tlog.Entry{}, errors.New("the -signature file does not hold a signed revocation; make one with 'scopex grant sign-revocation' without -options")
	}
	if entry.RevokedAt.After(time.Now()) {
		return tlog.Entry{}, errors.New("the signed revocation time is in the future; check the clocks of both computers")
	}
	return entry, nil
}

// maxClockDifference bounds the revocation time that a server may choose. The
// answer is valid for five minutes, so a larger difference is a wrong clock or
// an attempt to backdate the revocation.
const maxClockDifference = 10 * time.Minute

func (c *command) grantSignRevocation(_ context.Context, args []string) (int, error) {
	f := flags("grant sign-revocation")
	grantPath := f.String("grant", "", "Your own copy of the canonical grant `file`. Required.")
	keyPath := f.String("key", "", descEd25519Key+" Required.")
	keyID := f.String("key-id", "", "Active signer key `ID`. Required.")
	rawAt := f.String("at", "", descRevokeAt+" Not with -options.")
	optionsPath := f.String("options", "", "The server's answer `file` from its revoke options route. The time then comes from there. Default: none.")
	out := f.String("out", "", newFile("signed revocation")+" Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, ""); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "grant", "key", "key-id"); err != nil {
		return 2, err
	}
	if *rawAt != "" && *optionsPath != "" {
		return 2, flagError(f, "at", "is not allowed with -options")
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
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
	at, err := eventTime(*rawAt)
	if err != nil {
		return 2, err
	}
	ceremony := ""
	if *optionsPath != "" {
		if ceremony, at, err = revocationOptions(*optionsPath, g.OrgID, digest); err != nil {
			return 2, err
		}
	}
	if at.Before(g.IssuedAt) {
		return 2, errors.New("the revocation time is before the grant was issued")
	}
	fmt.Fprintf(c.err, "Signing the revocation of grant %s\n  organisation: %s\n  grant digest: %s\n  revoked at:   %s\n",
		shown(g.GrantID), shown(g.OrgID), hex.EncodeToString(digest[:]), at.Format(time.RFC3339Nano))
	private, err := privateEd(*keyPath)
	if err != nil {
		return 2, err
	}
	entry, err := signRevocation(*keyID, private, g.OrgID, digest, at)
	if err != nil {
		return 2, err
	}
	var wire []byte
	if *optionsPath != "" {
		wire, err = canon.Marshal(map[string]any{"ceremony_id": ceremony, "signature": entry.RevocationSignature})
	} else {
		wire, err = entry.Canonical()
	}
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, wire, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]any{"key_id": *keyID, "revoked_at": at}, "revocation signed")
}

// revocationOptions reads the server's answer and refuses a challenge that is
// not the revocation of this grant at the time the answer names.
func revocationOptions(path, org string, grantDigest canon.Digest) (ceremony string, at time.Time, err error) {
	options, err := readAnswer(path)
	if err != nil {
		return "", at, err
	}
	var challenge canon.Digest
	if err := options.field("ceremony_id", &ceremony); err != nil {
		return "", at, err
	}
	if err := options.field("revoked_at", &at); err != nil {
		return "", at, err
	}
	if err := options.field("challenge", &challenge); err != nil {
		return "", at, err
	}
	want, err := tlog.RevocationDigest(org, grantDigest, at)
	if err != nil || challenge != want {
		return "", at, errors.New("the server's challenge is not the revocation of this grant; nothing was signed. " +
			"Check that -grant is the grant you want to revoke. If it is, do not trust the server")
	}
	if now := time.Now(); at.After(now.Add(maxClockDifference)) || at.Before(now.Add(-maxClockDifference)) {
		return "", at, errors.New("the server's revocation time is more than 10 minutes from this computer's clock; check the clock and get new options")
	}
	return ceremony, at, nil
}

func (c *command) testerProve(_ context.Context, args []string) (int, error) {
	f := flags("tester prove")
	keyPath := f.String("key", "", descTesterKey)
	noncePath := f.String("nonce", "", "The verifier's nonce `file`, as scopexd serves it at /v1/verify/nonce. Required.")
	audience := f.String("audience", "", "Public `origin` of the server that will check the proof, such as https://scopex.example.test. Type it yourself, never copy it from the server's answer. Required.")
	grantPath := f.String("grant", "", descGrantFile)
	target := f.String("target", "", "Concrete `target`, spelled exactly as in the verification request. scopexd accepts at most 4,096 bytes. Required.")
	out := f.String("out", "", newFile("tester proof")+" Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "key", "nonce", "audience", "grant", "target"); err != nil {
		return 2, err
	}
	if err := serverOrigin(f, "audience", *audience); err != nil {
		return 2, err
	}
	if !grant.ValidText(*target, 8192, false) {
		return 2, flagError(f, "target", "is too long or holds control characters")
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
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
	served, err := readAnswer(*noncePath)
	if err != nil {
		return 2, err
	}
	var nonce verify.TesterNonce
	if err := served.field("nonce", &nonce); err != nil {
		return 2, err
	}
	private, err := privateEd(*keyPath)
	if err != nil {
		return 2, err
	}
	if !private.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(g.Tester.PublicKey)) {
		return 2, errors.New("the -key file does not hold the tester key that the grant names")
	}
	body, err := canon.Marshal(map[string]any{"nonce": nonce[:],
		"signature": ed25519.Sign(private, verify.TesterMessage(nonce, *audience, digest, *target))})
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, body, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]string{"grant_id": g.GrantID}, "tester proof written")
}

func (c *command) testerSignUp(_ context.Context, args []string) (int, error) {
	f := flags("tester signup-request")
	keyPath := f.String("key", "", descTesterKey)
	noncePath := f.String("nonce", "", "The server's nonce `file`, as scopexd serves it at /v1/testers/nonce. Required.")
	origin := f.String("origin", "", descServer)
	name := f.String("name", "", "Tester `name` for the account, up to 200 characters. Organisations see it. Required.")
	out := f.String("out", "", newFile("request body")+" Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "key", "nonce", "origin", "name"); err != nil {
		return 2, err
	}
	if err := serverOrigin(f, "origin", *origin); err != nil {
		return 2, err
	}
	if strings.TrimSpace(*name) == "" || !grant.ValidText(*name, 200, false) || strings.ContainsFunc(*name, grant.Disguised) {
		return 2, flagError(f, "name", "must be up to 200 characters, without control or invisible characters")
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	served, err := readAnswer(*noncePath)
	if err != nil {
		return 2, err
	}
	nonce, err := served.challenge("nonce")
	if err != nil {
		return 2, err
	}
	private, err := privateEd(*keyPath)
	if err != nil {
		return 2, err
	}
	public := private.Public().(ed25519.PublicKey)
	body, err := canon.Marshal(map[string]any{"name": *name, "public_key": []byte(public), "nonce": nonce,
		"signature": ed25519.Sign(private, sig.SignUpMessage(*origin, nonce, public))})
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, body, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]string{"origin": *origin}, "sign-up written")
}

const descTesterKey = "Private Ed25519 tester key `file`. Required."

func init() {
	addHelp(map[string]cmdHelp{
		"tester signup-request": {
			summary: "Write the request that creates a tester account on scopexd. It proves that you hold the private key, " +
				"which stays here. The signature is good for this server and this nonce only. A nonce lasts five minutes and works once. " +
				"To create the account over the network, use 'scopex tester signup'.",
			output: "Final outcome: 'sign-up written' on standard output. The file given with -out holds the JSON body for POST /v1/testers.",
		},
		"tester prove": {
			summary: "Prove to a server that you hold the tester key of a grant. The proof is good for this server, grant, " +
				"target and nonce only. A nonce lasts five minutes and works once.",
			output: "Final outcome: 'tester proof written' on standard output. The file given with -out holds the JSON object for " +
				"tester_proof in a verification request.",
		},
	})
}
