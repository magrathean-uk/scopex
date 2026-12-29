// Command gen writes the fuzz harness inputs: the universe of validly signed
// bundles (fuzz/oracle/universe), bundles from a dishonest log (fuzz/dishonest)
// and the seed corpora (fuzz/seeds). Everything is synthetic and deterministic:
// fixed throwaway keys, fixed times.
//
//	(cd fuzz && go run ./gen ..)            (from the repository root)
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/fuzz/fixture"
	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

type signer struct {
	id        string
	key       ed25519.PrivateKey // nil for a passkey
	assurance tlog.SignerAssurance
	revokeAt  time.Duration // offset from issue; noRevocation for none
	// site is where a passkey made the assertion, and whether it verified its user. It is empty for a raw key.
	site sig.WebAuthnPolicy
}

func (s signer) isPasskey() bool { return s.site.RPID != "" }

// enrolment returns the log entry that adds the key.
func (s signer) enrolment(orgID string, at time.Time) tlog.Entry {
	e := tlog.Entry{Type: tlog.KeyAdd, OrgID: orgID, KeyID: s.id,
		Assurance: s.assurance, RoleTitle: "Security", AddedAt: at}
	if s.isPasskey() {
		e.Alg, e.PublicKey = sig.WebAuthn, passkeyCOSE()
	} else {
		e.Alg, e.PublicKey = sig.Ed25519, s.key[32:]
	}
	return e
}

func (s signer) sign(digest canon.Digest) (sig.Envelope, error) {
	if s.isPasskey() {
		return passkeyAssertion(s.id, s.site, digest)
	}
	return sig.Sign(s.id, s.key, sig.PurposeGrant, digest)
}

// passkeyKey is the throwaway P-256 key of the one passkey.
func passkeyKey() *ecdsa.PrivateKey {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{6}, 32))
	if err != nil {
		panic(err)
	}
	return key
}

// passkeyCOSE returns the public key as the deterministic COSE_Key {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
func passkeyCOSE() []byte {
	point, err := passkeyKey().PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	cose = append(cose, point[1:33]...)
	cose = append(cose, 0x22, 0x58, 0x20)
	return append(cose, point[33:]...)
}

// passkeyAssertion does what a browser and an authenticator do for a grant.
// Each change edits the client data and the flags before the passkey signs them.
func passkeyAssertion(keyID string, site sig.WebAuthnPolicy, digest canon.Digest, changes ...func(client []byte, flags *byte) []byte) (sig.Envelope, error) {
	challenge := sig.PurposeGrant.Challenge(digest)
	client := fmt.Appendf(nil, `{"type":"webauthn.get","challenge":"%s","origin":"%s","crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge[:]), site.Origins[0])
	flags := byte(0x01) // user present
	if site.RequireUserVerification {
		flags |= 0x04
	}
	for _, change := range changes {
		client = change(client, &flags)
	}
	rp := canon.Sum([]byte(site.RPID))
	data := append(rp[:], flags, 0, 0, 0, 0)
	clientHash := canon.Sum(client)
	signed := canon.Sum(append(bytes.Clone(data), clientHash[:]...))
	// Without a random source the signature is deterministic (RFC 6979).
	der, err := passkeyKey().Sign(nil, signed[:], crypto.SHA256)
	if err != nil {
		return sig.Envelope{}, err
	}
	der, err = sig.CanonicalES256Signature(der)
	return sig.Envelope{KeyID: keyID, Alg: sig.WebAuthn, Signature: der, AuthenticatorData: data, ClientDataJSON: client}, err
}

const noRevocation = time.Duration(1<<63 - 1)

type variant struct {
	name    string
	signers []signer
	revoke  bool // also revoke the grant in the log (not visible in the bundle)
	change  func(*grant.Grant)
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	must := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
	}
	admin := signer{id: "signer-1", key: seedKey(2), assurance: tlog.IDPAdmin, revokeAt: noRevocation}
	member := signer{id: "signer-2", key: seedKey(5), assurance: tlog.IDPMember, revokeAt: noRevocation}
	revokedMember := signer{id: "signer-1", key: seedKey(2), assurance: tlog.IDPMember, revokeAt: 25 * time.Minute}
	owner := signer{id: "signer-1", key: seedKey(2), assurance: tlog.SignerDomainControl, revokeAt: noRevocation}
	passkeyAt := func(name string, site sig.WebAuthnPolicy) variant {
		s := signer{id: "signer-1", assurance: tlog.IDPAdmin, revokeAt: noRevocation, site: site}
		return variant{name, []signer{s}, false, func(g *grant.Grant) {
			g.GrantID = "UUUUUUUUUUUUUUUUUUUUUUUUUU"
			g.Exclusions = append(g.Exclusions,
				grant.Exclusion{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/api/admin"})
		}}
	}
	variants := []variant{
		{"golden", []signer{admin}, true, nil},
		{"member-revoked-after", []signer{revokedMember}, true, func(g *grant.Grant) {
			g.GrantID = "EEEEEEEEEEEEEEEEEEEEEEEEEE"
		}},
		{"two-signers", []signer{admin, member}, false, func(g *grant.Grant) {
			g.GrantID = "IIIIIIIIIIIIIIIIIIIIIIIIII"
			g.Activities = []grant.Activity{grant.Recon, grant.VulnScan}
		}},
		{"domain-control", []signer{owner}, false, func(g *grant.Grant) {
			g.GrantID = "YYYYYYYYYYYYYYYYYYYYYYYYYY"
		}},
		{"urls-hours", []signer{admin}, false, func(g *grant.Grant) {
			g.GrantID = "MMMMMMMMMMMMMMMMMMMMMMMMMM"
			g.Targets = []grant.Target{
				{Selector: grant.Selector{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/api"}, Basis: grant.OrgDomain},
				{Selector: grant.Selector{Type: grant.URL, Scheme: "http", Host: "192.0.2.7", Port: 8080, PathPrefix: "/"}, Basis: grant.Asserted},
				{Selector: grant.Selector{Type: grant.CIDR, CIDR: "2001:db8::/48"}, Basis: grant.Asserted},
			}
			g.Exclusions = []grant.Exclusion{{Type: grant.URL, Scheme: "https", Host: "app.example.test", PathPrefix: "/api/admin"}}
			g.Activities = []grant.Activity{grant.Recon, grant.VulnScan, grant.Exploit, grant.CredentialAttacks}
			g.Constraints = grant.Constraints{
				Flags:         []grant.ConstraintFlag{grant.BusinessHoursOnly, grant.NoDataExfil, grant.NoDoS},
				BusinessHours: &grant.BusinessHours{Timezone: "Europe/London", Start: "09:00", End: "17:30"},
			}
			g.Notes = "line one\nline two\tTab éè 中文"
		}},
		{"cloud-app", []signer{admin}, false, func(g *grant.Grant) {
			g.GrantID = "QQQQQQQQQQQQQQQQQQQQQQQQQQ"
			g.Targets = []grant.Target{
				{Selector: grant.Selector{Type: grant.CloudAccount, Provider: "aws", AccountID: "123456789012"}, Basis: grant.Asserted},
				{Selector: grant.Selector{Type: grant.App, Store: "ios", BundleID: "test.example.app"}, Basis: grant.Asserted},
				{Selector: grant.Selector{Type: grant.Domain, Domain: "example.test"}, Basis: grant.OrgDomain},
			}
			g.Exclusions = []grant.Exclusion{}
			g.Activities = []grant.Activity{grant.Recon, grant.DoS}
			g.Constraints = grant.Constraints{Flags: []grant.ConstraintFlag{}}
		}},
		passkeyAt("passkey", fixture.WebAuthn),
	}

	logKey, logVerifier, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), fixture.LogOrigin)
	must(err)
	policy := verify.Policy{LogOrigin: fixture.LogOrigin, LogVerifierKey: logVerifier, WebAuthn: fixture.WebAuthn}
	universe := map[string][]byte{}
	wires := map[string][]byte{}
	for _, v := range variants {
		wire := build(v)
		must(authenticates(v.name, wire, policy))
		wires[v.name] = wire
		universe[v.name+".json"] = wire
	}
	golden, err := os.ReadFile(filepath.Join(root, "testdata", "golden", "bundle.json"))
	must(err)
	if !bytes.Equal(golden, wires["golden"]) {
		must(fmt.Errorf("generated golden bundle differs from testdata/golden/bundle.json: update the generator"))
	}

	// Bundle seeds: every universe bundle, near-valid mutations of some, a few schema probes.
	bundleSeeds := maps.Clone(wires)
	for name, mut := range mutations(golden) {
		bundleSeeds["mut-"+name] = mut
	}
	for name, mut := range mutations(wires["urls-hours"]) {
		bundleSeeds["mut-urls-"+name] = mut
	}
	for bundleName, names := range map[string][]string{
		"member-revoked-after": {"assurance-raised", "key-revocation-redated", "key-revocation-removed"},
		"two-signers":          {"assurance-raised"},
		"passkey":              {"notes-edited", "sig-flipped"},
	} {
		muts := mutations(wires[bundleName])
		for _, name := range names {
			if muts[name] == nil {
				must(fmt.Errorf("mutation %s does not apply to %s", name, bundleName))
			}
			bundleSeeds["mut-"+bundleName+"-"+name] = muts[name]
		}
	}
	bundleSeeds["mut-sig-for-revocation"], err = resigned(golden, sig.PurposeRevocation)
	must(err)
	bundleSeeds["mut-sig-bare-digest"], err = resigned(golden, sig.PurposeLegacy)
	must(err)
	// Both pass every policy check on an assertion, so only the signature itself refuses them.
	bundleSeeds["mut-passkey-sign-count"], err = tampered(wires["passkey"], func(b *bundle.Bundle, _ canon.Digest) {
		b.Signatures[0].AuthenticatorData[36]++
	})
	must(err)
	bundleSeeds["mut-passkey-client-data"], err = tampered(wires["passkey"], func(b *bundle.Bundle, _ canon.Digest) {
		b.Signatures[0].ClientDataJSON = bytes.Replace(b.Signatures[0].ClientDataJSON, []byte("{"), []byte(`{"other":1,`), 1)
	})
	must(err)
	bundleSeeds["mut-two-signers-second-sig-flipped"], err = tampered(wires["two-signers"], func(b *bundle.Bundle, _ canon.Digest) {
		b.Signatures[1].Signature[0] ^= 1
	})
	must(err)
	dishonest := map[string][]byte{}
	for name, change := range dishonestLogs {
		dishonest[name], err = relogged(wires["two-signers"], logKey, change)
		must(err)
	}
	// The passkey really signed these, but where the policy does not accept it: a signer lured to another site,
	// or an authenticator that did not verify its user.
	for name, change := range map[string]func(*sig.WebAuthnPolicy){
		"passkey-other-origin":    func(p *sig.WebAuthnPolicy) { p.Origins = []string{"https://scopex.other.test"} },
		"passkey-other-rp":        func(p *sig.WebAuthnPolicy) { p.RPID = "scopex.other.test" },
		"passkey-unverified-user": func(p *sig.WebAuthnPolicy) { p.RequireUserVerification = false },
	} {
		site := fixture.WebAuthn
		change(&site)
		bundleSeeds[name] = build(passkeyAt(name, site))
	}
	// It signed these at the right site, but not as an assertion that a present user made there.
	inClient := func(old, new string) func([]byte, *byte) []byte {
		return func(client []byte, _ *byte) []byte { return bytes.Replace(client, []byte(old), []byte(new), 1) }
	}
	for name, change := range map[string]func([]byte, *byte) []byte{
		"passkey-registration": inClient("webauthn.get", "webauthn.create"),
		"passkey-cross-origin": inClient(`"crossOrigin":false`, `"crossOrigin":true`),
		"passkey-top-origin":   inClient(`"crossOrigin":false`, `"crossOrigin":false,"topOrigin":"https://scopex.other.test"`),
		"passkey-absent-user":  func(client []byte, flags *byte) []byte { *flags &^= 0x01; return client },
		// Backed up, although the passkey says that it cannot be.
		"passkey-backup-state": func(client []byte, flags *byte) []byte { *flags |= 0x10; return client },
	} {
		var signErr error
		bundleSeeds[name], err = tampered(wires["passkey"], func(b *bundle.Bundle, digest canon.Digest) {
			b.Signatures[0], signErr = passkeyAssertion("signer-1", fixture.WebAuthn, digest, change)
		})
		must(errors.Join(signErr, err))
	}
	bundleSeeds["empty-object"] = []byte(`{}`)
	bundleSeeds["version-only"] = []byte(`{"v":1}`)
	bundleSeeds["pretty-golden"] = prettify(golden)

	// Scope seeds: target selector, exclusion selector and query, one on each line.
	scopeSeeds := map[string][]byte{}
	for name, lines := range map[string][3]string{
		"domain-allowed":          {"*.example.test", "excluded.example.test", "https://ok.example.test/api"},
		"domain-excluded":         {"*.example.test", "excluded.example.test", "EXCLUDED.example.test."},
		"domain-deeper":           {"*.example.test", "excluded.example.test", "a.b.example.test"},
		"domain-unicode":          {"*.example.test", "bücher.example.test", "https://BÜCHER.example.test/"},
		"domain-public-suffix":    {"*.co.uk", "excluded.example.test", "example.co.uk"},
		"path-allowed":            {"https://app.example.test/api", "https://app.example.test/api/admin", "https://app.example.test/api/v1"},
		"path-sibling":            {"https://app.example.test/api", "https://app.example.test/api/admin", "https://app.example.test/api/administrator"},
		"path-outside":            {"https://app.example.test/api", "https://app.example.test/api/admin", "https://app.example.test/apis"},
		"path-excluded":           {"https://app.example.test/api", "https://app.example.test/api/admin", "https://app.example.test/api/ADMIN./x"},
		"path-excluded-dots":      {"app.example.test", "https://app.example.test/admin", "https://app.example.test/public/%2e%2e/admin"},
		"path-excluded-port":      {"app.example.test", "https://app.example.test/admin", "http://app.example.test:8080/admin"},
		"path-excluded-host":      {"app.example.test", "https://app.example.test/admin", "app.example.test"},
		"path-excluded-fullwidth": {"app.example.test", "https://app.example.test/admin", "https://app.example.test/%EF%BD%81dmin"},
		"address-allowed":         {"192.0.2.0/24", "192.0.2.128/25", "192.0.2.5"},
		"address-excluded":        {"192.0.2.0/24", "192.0.2.128/25", "http://[::ffff:192.0.2.200]:8080/"},
		"address-v6":              {"2001:db8::/48", "2001:db8:0:1::/64", "2001:db8:0:2::1"},
		"account-allowed":         {"cloud-account:aws:123456789012", "cloud-account:aws:210987654321", "cloud-account:AWS:123456789012"},
		"app-excluded":            {"app:ios:test.example.app", "app:ios:test.example.app", "app:ios:test.example.app"},
	} {
		scopeSeeds[name] = []byte(strings.Join(lines[:], "\n"))
	}

	// PDF seeds: carriers written by the repo's own writer, plus structural damage and hand-made edge cases.
	const verifyURL = "https://scopex.example.test/verify"
	pdfSeeds := map[string][]byte{}
	for name, wire := range wires {
		c, err := newCarrier(wire, verifyURL)
		must(err)
		pdfSeeds[name] = c.table()
	}
	plain, err := newCarrier(golden, "")
	must(err)
	pdfSeeds["golden-no-url"] = plain.table()
	pdf := pdfSeeds["golden"]
	pdfSeeds["golden-truncated"] = pdf[:len(pdf)*2/3]
	pdfSeeds["golden-tail"] = append(bytes.Clone(pdf), []byte("\n%%scopex-trailing\n")...)
	pdfSeeds["golden-junk-prefix"] = append([]byte("junk\n"), pdf...)
	for name, mut := range mutations(wires["member-revoked-after"]) {
		// Carry a bundle the verifier rejects: Build refuses undecodable input, so only
		// mutations that still decode become carriers.
		if _, err := bundle.Decode(mut); err != nil {
			continue
		}
		c, err := newCarrier(mut, "")
		must(err)
		pdfSeeds["carrying-"+name] = c.table()
	}
	withURL, err := newCarrier(golden, verifyURL)
	must(err)
	for name, pdf := range pdfEdgeCases(withURL) {
		pdfSeeds["edge-"+name] = pdf
	}
	for _, name := range []string{"edge-objstm-xrefstm", "edge-incremental-update"} {
		if wire, err := pdfcarrier.Extract(context.Background(), pdfSeeds[name]); err != nil || !bytes.Equal(wire, golden) {
			must(fmt.Errorf("%s does not give its bundle back: %v", name, err))
		}
	}

	// Everything is built and checked by now, so a generator that fails has not touched the previous set.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	must(replaceFolders(ctx, filepath.Join(root, "fuzz"), map[string]map[string][]byte{
		"oracle/universe": universe,
		// These are no seeds. The log key really signed them, so one that a fuzzer makes valid again, by leaving
		// out a revocation for example, is not the forgery that the oracle would report.
		"dishonest":                  dishonest,
		"seeds/bundle_decode_verify": bundleSeeds,
		"seeds/scope_match":          scopeSeeds,
		"seeds/pdfcarrier_extract":   pdfSeeds,
		"seeds/extract":              pdfSeeds, // the existing FuzzExtract target takes the same carriers
	}))
}

// authenticates refuses a universe bundle that the verifier does not accept as signed and logged.
func authenticates(name string, wire []byte, policy verify.Policy) error {
	v := verify.VerifyBytes(context.Background(), wire, "example.test", fixture.Time, policy, nil)
	if v.Untrusted == nil {
		return fmt.Errorf("generated bundle %s does not authenticate: %s %v", name, v.Status, v.Reasons)
	}
	return nil
}

func build(v variant) []byte {
	ctx := context.Background()
	fixtureTime := fixture.Time
	dir, err := os.MkdirTemp("", "scopex-gen")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	db, err := store.OpenSQLite(ctx, filepath.Join(dir, "gen.sqlite"), store.Create)
	if err != nil {
		panic(err)
	}
	defer db.Close()
	identity := []byte("synthetic identity evidence")
	org := tlog.Entry{Type: tlog.OrgRegister, OrgID: "example-org", Domains: []string{"example.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(identity)}
	tester := seedKey(3)
	g := grant.Grant{
		V: grant.Version, LogOrigin: fixture.LogOrigin, GrantID: "AAAAAAAAAAAAAAAAAAAAAAAAAA", OrgID: org.OrgID, OrgDomains: org.Domains,
		Tester: grant.Tester{Name: "Fixture Tester", PublicKey: tester[32:]},
		Targets: []grant.Target{
			{Selector: grant.Selector{Type: grant.Domain, Domain: "*.example.test"}, Basis: grant.OrgDomain},
			{Selector: grant.Selector{Type: grant.CIDR, CIDR: "192.0.2.0/24"}, Basis: grant.Asserted},
		},
		Exclusions: []grant.Exclusion{{Type: grant.Domain, Domain: "excluded.example.test"}},
		NotBefore:  fixtureTime.Add(-time.Minute), NotAfter: fixtureTime.Add(7 * 24 * time.Hour),
		Activities: []grant.Activity{grant.Recon}, Constraints: grant.Constraints{Flags: []grant.ConstraintFlag{grant.NoDoS}},
		Contact: "soc@example.test", Notes: "<fixture> — free text", Salt: bytes.Repeat([]byte{0x44}, 32),
		IssuedAt: fixtureTime.Add(-30 * time.Minute),
	}
	if v.change != nil {
		v.change(&g)
	}
	digest, err := g.Digest()
	if err != nil {
		panic(fmt.Errorf("%s: %w", v.name, err))
	}
	logKey, _, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), fixture.LogOrigin)
	if err != nil {
		panic(err)
	}
	if err := db.Update(ctx, func(w store.Writer) error {
		if _, err := w.RegisterOrg(org, identity); err != nil {
			return err
		}
		var sigs []sig.Envelope
		for _, s := range v.signers {
			if _, err := w.AddKey(s.enrolment(org.OrgID, fixtureTime.Add(-time.Hour))); err != nil {
				return err
			}
			e, err := s.sign(digest)
			if err != nil {
				return err
			}
			sigs = append(sigs, e)
		}
		if _, err := w.IssueGrant(g, sigs, v.signers[0].site); err != nil {
			return err
		}
		if v.revoke {
			s := v.signers[0]
			revokedAt := fixtureTime.Add(-10 * time.Minute)
			revokeDigest, err := tlog.RevocationDigest(org.OrgID, digest, revokedAt)
			if err != nil {
				return err
			}
			e, err := sig.Sign(s.id, s.key, sig.PurposeRevocation, revokeDigest)
			if err != nil {
				return err
			}
			if _, err := w.RevokeGrant(tlog.Entry{Type: tlog.GrantRevoke, OrgID: org.OrgID, GrantDigest: digest,
				RevokedAt: revokedAt, RevocationSignature: &e}, sig.WebAuthnPolicy{}); err != nil {
				return err
			}
		}
		for _, s := range v.signers {
			if s.revokeAt != noRevocation {
				key := s.enrolment(org.OrgID, fixtureTime.Add(-time.Hour))
				key.Type, key.RevokedAt = tlog.KeyRevoke, g.IssuedAt.Add(s.revokeAt)
				if _, err := w.RevokeKey(key); err != nil {
					return err
				}
			}
		}
		_, signed, err := tlog.NewCheckpoint(w, fixture.LogOrigin, logKey, fixtureTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(signed, tlog.Extras{
			Cosignatures:   [][]byte{[]byte("opaque witness evidence")},
			TimestampProof: []byte("opaque timestamp evidence"),
		})
	}); err != nil {
		panic(fmt.Errorf("%s: %w", v.name, err))
	}
	b, err := evidence.Build(ctx, db, g.GrantID)
	if err != nil {
		panic(err)
	}
	wire, err := b.Canonical()
	if err != nil {
		panic(err)
	}
	return wire
}
