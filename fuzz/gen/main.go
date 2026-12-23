// Command gen writes the fuzz harness inputs: the universe of validly signed
// bundles (fuzz/oracle/universe) and the seed corpora (fuzz/seeds). Everything
// is synthetic and deterministic: fixed throwaway keys, fixed times.
//
//	(cd fuzz && go run ./gen ..)            (from the repository root)
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/fuzz/fixture"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

type signer struct {
	id        string
	key       ed25519.PrivateKey
	assurance tlog.SignerAssurance
	revokeAt  time.Duration // offset from issue; noRevocation for none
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
	admin := signer{"signer-1", seedKey(2), tlog.IDPAdmin, noRevocation}
	member := signer{"signer-2", seedKey(5), tlog.IDPMember, noRevocation}
	revokedMember := signer{"signer-1", seedKey(2), tlog.IDPMember, 25 * time.Minute}
	variants := []variant{
		{"golden", []signer{admin}, true, nil},
		{"member-revoked-after", []signer{revokedMember}, true, func(g *grant.Grant) {
			g.GrantID = "EEEEEEEEEEEEEEEEEEEEEEEEEE"
		}},
		{"two-signers", []signer{admin, member}, false, func(g *grant.Grant) {
			g.GrantID = "IIIIIIIIIIIIIIIIIIIIIIIIII"
			g.Activities = []grant.Activity{grant.Recon, grant.VulnScan}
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
	}

	universe := filepath.Join(root, "fuzz", "oracle", "universe")
	must(os.RemoveAll(universe))
	must(os.MkdirAll(universe, 0o755))
	var wires [][]byte
	for _, v := range variants {
		wire := build(v)
		wires = append(wires, wire)
		must(os.WriteFile(filepath.Join(universe, v.name+".json"), wire, 0o644))
	}
	golden, err := os.ReadFile(filepath.Join(root, "testdata", "golden", "bundle.json"))
	must(err)
	if !bytes.Equal(golden, wires[0]) {
		must(fmt.Errorf("generated golden bundle differs from testdata/golden/bundle.json: update the generator"))
	}

	// Bundle seeds: every universe bundle, near-valid mutations of one, a few schema probes.
	seeds := filepath.Join(root, "fuzz", "seeds")
	bundleSeeds := map[string][]byte{}
	for i, v := range variants {
		bundleSeeds[v.name] = wires[i]
	}
	for name, mut := range mutations(golden) {
		bundleSeeds["mut-"+name] = mut
	}
	for name, mut := range mutations(wires[3]) {
		bundleSeeds["mut-urls-"+name] = mut
	}
	bundleSeeds["empty-object"] = []byte(`{}`)
	bundleSeeds["version-only"] = []byte(`{"v":1}`)
	bundleSeeds["pretty-golden"] = prettify(golden)
	writeSeeds(must, filepath.Join(seeds, "bundle_decode_verify"), bundleSeeds)

	// PDF seeds: carriers written by the repo's own writer, plus structural damage and hand-made edge cases.
	pdfSeeds := map[string][]byte{}
	for i, v := range variants {
		pdf, err := pdfcarrier.Build(context.Background(), wires[i], "https://scopex.example.test/verify")
		must(err)
		pdfSeeds[v.name] = pdf
		if i == 0 {
			pdfSeeds["golden-no-url"], err = pdfcarrier.Build(context.Background(), wires[i], "")
			must(err)
			pdfSeeds["golden-truncated"] = pdf[:len(pdf)*2/3]
			pdfSeeds["golden-tail"] = append(bytes.Clone(pdf), []byte("\n%%scopex-trailing\n")...)
			pdfSeeds["golden-junk-prefix"] = append([]byte("junk\n"), pdf...)
		}
	}
	for name, mut := range mutations(wires[1]) {
		// Carry a bundle the verifier rejects: Build refuses undecodable input, so only
		// mutations that still decode become carriers.
		if pdf, err := pdfcarrier.Build(context.Background(), mut, ""); err == nil {
			pdfSeeds["carrying-"+name] = pdf
		}
	}
	for name, pdf := range pdfEdgeCases(pdfSeeds["golden"]) {
		pdfSeeds["edge-"+name] = pdf
	}
	writeSeeds(must, filepath.Join(seeds, "pdfcarrier_extract"), pdfSeeds)
	// The existing FuzzExtract target takes the same carriers.
	writeSeeds(must, filepath.Join(seeds, "extract"), pdfSeeds)
}

func writeSeeds(must func(error), dir string, files map[string][]byte) {
	must(os.RemoveAll(dir))
	must(os.MkdirAll(dir, 0o755))
	for name, data := range files {
		must(os.WriteFile(filepath.Join(dir, name), data, 0o644))
	}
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
			key := tlog.Entry{Type: tlog.KeyAdd, OrgID: org.OrgID, KeyID: s.id, PublicKey: s.key[32:],
				Alg: sig.Ed25519, Assurance: s.assurance, RoleTitle: "Security", AddedAt: fixtureTime.Add(-time.Hour)}
			if _, err := w.AddKey(key); err != nil {
				return err
			}
			e, err := sig.Sign(s.id, s.key, sig.PurposeGrant, digest)
			if err != nil {
				return err
			}
			sigs = append(sigs, e)
		}
		if _, err := w.IssueGrant(g, sigs, sig.WebAuthnPolicy{}); err != nil {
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
				key := tlog.Entry{Type: tlog.KeyRevoke, OrgID: org.OrgID, KeyID: s.id, PublicKey: s.key[32:],
					Alg: sig.Ed25519, Assurance: s.assurance, RoleTitle: "Security", AddedAt: fixtureTime.Add(-time.Hour),
					RevokedAt: g.IssuedAt.Add(s.revokeAt)}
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
