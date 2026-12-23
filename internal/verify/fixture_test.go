package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

var fixtureTime = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

const fixtureOrigin = "log.example.test/scopex"
const allowedTarget = "https://ok.example.test/api"
const noKeyRevocation = time.Duration(1<<63 - 1)

func seededKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// logKeys returns the private and public signed-note keys of the fixture log.
func logKeys(t testing.TB) (private, public string) {
	t.Helper()
	private, public, err := note.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{4}, 32)), fixtureOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

// memoryLog accepts leaves in any order, as a dishonest operator could write
// them. The store refuses most of these logs.
type memoryLog struct {
	leaves [][]byte
	hashes []tlog.Hash
}

func (l *memoryLog) LeafCount() (int64, error)        { return int64(len(l.leaves)), nil }
func (l *memoryLog) Leaf(index int64) ([]byte, error) { return l.leaves[index], nil }

func (l *memoryLog) ReadHashes(indices []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indices))
	for i, index := range indices {
		out[i] = l.hashes[index]
	}
	return out, nil
}

func (l *memoryLog) AppendLeaf(_ int64, leaf []byte, hashes []tlog.Hash) error {
	l.leaves = append(l.leaves, leaf)
	l.hashes = append(l.hashes, hashes...)
	return nil
}

// madeLog lists the leaves of a log and the positions that the bundle proves.
// A zero revoke means that the bundle carries no key revocation; otherwise it
// is the revocation of the first key.
type madeLog struct {
	entries    []tlog.Entry
	org, issue int
	keys       []int
	revoke     int
	at         time.Time
}

// with returns a copy with more leaves. The bundle does not prove them.
func (l madeLog) with(entries ...tlog.Entry) madeLog {
	l.entries = append(slices.Clone(l.entries), entries...)
	l.keys = slices.Clone(l.keys)
	return l
}

// tree signs a head of the log and returns a function that proves its leaves.
func (l madeLog) tree(t testing.TB, at time.Time) (*memoryLog, tlog.Head, string, func(int) bundle.EntryProof) {
	t.Helper()
	log := &memoryLog{}
	for _, entry := range l.entries {
		if _, err := tlog.Append(log, entry); err != nil {
			t.Fatal(err)
		}
	}
	private, _ := logKeys(t)
	head, signed, err := tlog.NewCheckpoint(log, fixtureOrigin, private, at)
	if err != nil {
		t.Fatal(err)
	}
	return log, head, string(signed), func(index int) bundle.EntryProof {
		t.Helper()
		proof, err := tlog.ProveInclusion(log, head.Size, int64(index))
		if err != nil {
			t.Fatal(err)
		}
		return bundle.EntryProof{Entry: l.entries[index], Proof: proof}
	}
}

// build returns the fixture bundle with genuine proofs from this log.
func (l madeLog) build(t testing.TB, f fixture) bundle.Bundle {
	t.Helper()
	_, _, signed, prove := l.tree(t, l.at)
	b := f.bundle
	b.Organisation, b.Issue, b.Checkpoint, b.Keys = prove(l.org), prove(l.issue), signed, nil
	for _, key := range l.keys {
		b.Keys = append(b.Keys, bundle.KeyProof{Enrolment: prove(key)})
	}
	if l.revoke != 0 {
		revocation := prove(l.revoke)
		b.Keys[0].Revocation = &revocation
	}
	return b
}

// status answers revocation queries from this log under a fresh head, as a live
// service does.
func (l madeLog) status(t testing.TB, at time.Time) RevocationStatusFunc {
	return func(_ context.Context, q RevocationQuery) (RevocationStatus, error) {
		t.Helper()
		log, head, signed, prove := l.tree(t, at)
		consistency, err := tlog.ProveConsistency(log, q.From, head.Size)
		if err != nil {
			return RevocationStatus{}, err
		}
		s := RevocationStatus{V: RevocationStatusVersion, Checkpoint: signed, Consistency: consistency,
			Revocations: []bundle.EntryProof{}}
		grantRevoked, missing := false, slices.Clone(q.SignerKeyIDs)
		for i, e := range l.entries {
			switch {
			case e.OrgID != q.OrgID:
			case e.Type == tlog.GrantRevoke && e.GrantDigest == q.GrantDigest && !grantRevoked:
				grantRevoked = true
				s.Revocations = append(s.Revocations, prove(i))
				if key := slices.IndexFunc(l.entries, func(k tlog.Entry) bool {
					return k.Type == tlog.KeyAdd && k.KeyID == e.RevocationSignature.KeyID
				}); key >= 0 {
					proved := prove(key)
					s.RevokingKey = &proved
				}
			case e.Type == tlog.KeyRevoke && slices.Contains(missing, e.KeyID):
				s.Revocations = append(s.Revocations, prove(i))
				missing = slices.DeleteFunc(missing, func(id string) bool { return id == e.KeyID })
			}
		}
		if !grantRevoked || len(missing) != 0 {
			s.NotRevoked = signAbsence(t, signed, head.Size, q, !grantRevoked, missing)
		}
		return s, nil
	}
}

func signAbsence(t testing.TB, checkpoint string, size int64, q RevocationQuery, missingGrant bool, missingKeys []string) string {
	t.Helper()
	text, err := AbsenceNote(checkpoint, size, q, missingGrant, missingKeys)
	if err != nil {
		t.Fatal(err)
	}
	private, _ := logKeys(t)
	signer, err := note.NewSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// fixture is one authentic bundle, the log it comes from, and a policy whose
// revocation source answers from that log.
type fixture struct {
	bundle         bundle.Bundle
	wire           []byte
	log            madeLog
	policy         Policy
	signer, tester ed25519.PrivateKey
}

func makeFixture(t testing.TB, assurance tlog.SignerAssurance, revocationOffset time.Duration, customise ...func(*grant.Grant)) fixture {
	t.Helper()
	return makeFixtureWithRevocations(t, assurance, revocationOffset, false, customise...)
}

func makeFixtureWithRevocations(t testing.TB, assurance tlog.SignerAssurance, revocationOffset time.Duration, revokeGrant bool, customise ...func(*grant.Grant)) fixture {
	t.Helper()
	evidence := []byte("synthetic identity evidence")
	org := tlog.Entry{Type: tlog.OrgRegister, OrgID: "example-org", Domains: []string{"example.test"},
		Method: tlog.OIDCTenant, Level: tlog.Tenant, EvidenceDigest: canon.Sum(evidence)}
	f := fixture{signer: seededKey(2), tester: seededKey(3)}
	key := tlog.Entry{Type: tlog.KeyAdd, OrgID: org.OrgID, KeyID: "signer-1", PublicKey: f.signer[32:],
		Alg: sig.Ed25519, Assurance: assurance, RoleTitle: "Security", AddedAt: fixtureTime.Add(-time.Hour)}
	g := grant.Grant{
		V: grant.Version, LogOrigin: fixtureOrigin,
		GrantID: "AAAAAAAAAAAAAAAAAAAAAAAAAA", OrgID: org.OrgID, OrgDomains: org.Domains,
		Tester: grant.Tester{Name: "Fixture Tester", PublicKey: f.tester[32:]},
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
	for _, change := range customise {
		change(&g)
	}
	digest, err := g.Digest()
	if err != nil {
		t.Fatal(err)
	}
	issue := tlog.Entry{Type: tlog.GrantIssue, OrgID: org.OrgID, GrantDigest: digest,
		SignerKeyIDs: []string{key.KeyID}, IssuedAt: g.IssuedAt}
	f.log = madeLog{entries: []tlog.Entry{org, key, issue}, org: 0, keys: []int{1}, issue: 2, at: fixtureTime}
	if revokeGrant {
		f.log = f.log.with(f.revocation(t, fixtureTime.Add(-10*time.Minute)))
	}
	if revocationOffset != noKeyRevocation {
		key.Type, key.RevokedAt = tlog.KeyRevoke, g.IssuedAt.Add(revocationOffset)
		f.log.revoke = len(f.log.entries)
		f.log = f.log.with(key)
	}
	_, public := logKeys(t)
	f.policy = Policy{LogOrigin: fixtureOrigin, LogVerifierKey: public, RevocationStatus: f.log.status(t, fixtureTime)}
	f.bundle = bundle.Bundle{V: bundle.Version, Grant: g, IdentityEvidence: evidence,
		Signatures: []sig.Envelope{f.sign(t, sig.PurposeGrant, digest)},
		Extras: tlog.Extras{
			Cosignatures:   [][]byte{[]byte("opaque witness evidence")},
			TimestampProof: []byte("opaque timestamp evidence"),
		}}
	f.bundle = f.log.build(t, f)
	f.wire, err = f.bundle.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) sign(t testing.TB, purpose sig.Purpose, digest canon.Digest) sig.Envelope {
	t.Helper()
	signature, err := sig.Sign("signer-1", f.signer, purpose, digest)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// revocation is a leaf that revokes the fixture grant, signed by its signer.
func (f fixture) revocation(t testing.TB, at time.Time) tlog.Entry {
	t.Helper()
	issue := f.log.entries[f.log.issue]
	digest, err := tlog.RevocationDigest(issue.OrgID, issue.GrantDigest, at)
	if err != nil {
		t.Fatal(err)
	}
	signature := f.sign(t, sig.PurposeRevocation, digest)
	return tlog.Entry{Type: tlog.GrantRevoke, OrgID: issue.OrgID, GrantDigest: issue.GrantDigest, RevokedAt: at,
		RevocationSignature: &signature}
}

func (f fixture) query() RevocationQuery {
	issue := f.bundle.Issue.Entry
	return RevocationQuery{V: RevocationStatusVersion, OrgID: issue.OrgID, GrantDigest: issue.GrantDigest,
		SignerKeyIDs: issue.SignerKeyIDs, From: int64(len(f.log.entries))}
}

const passkeyRPID, passkeyOrigin = "example.test", "https://example.test"

// Authenticator data flags.
const userPresent, userVerified = 0x01, 0x04

// passkey is a software authenticator with a fixed P-256 key, the usual kind.
type passkey struct {
	key    *ecdsa.PrivateKey
	public []byte
}

func newPasskey(t testing.TB) passkey {
	t.Helper()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// A COSE_Key map for ES256: key type 2, algorithm -7, curve 1, then x and y.
	public := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	public = append(append(public, 0x22, 0x58, 0x20), point[33:]...)
	return passkey{key, public}
}

// sign makes a browser assertion. Signing without randomness is deterministic,
// so that a golden file can hold the result.
func (p passkey) sign(t testing.TB, purpose sig.Purpose, digest canon.Digest, flags byte) sig.Envelope {
	t.Helper()
	challenge := purpose.Challenge(digest)
	client := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge[:]) +
		`","origin":"` + passkeyOrigin + `","crossOrigin":false}`)
	rpHash, clientHash := canon.Sum([]byte(passkeyRPID)), canon.Sum(client)
	authenticator := append(rpHash[:], flags, 0, 0, 0, 1) // Counter 1.
	signed := canon.Sum(append(bytes.Clone(authenticator), clientHash[:]...))
	der, err := p.key.Sign(nil, signed[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sig.CanonicalES256Signature(der)
	if err != nil {
		t.Fatal(err)
	}
	return sig.Envelope{KeyID: "signer-1", Alg: sig.WebAuthn, Signature: signature,
		AuthenticatorData: authenticator, ClientDataJSON: client}
}

// passkeyFixture is the usual fixture with a grant that a passkey signed.
func passkeyFixture(t testing.TB, flags byte) fixture {
	t.Helper()
	f := makeFixture(t, tlog.IDPAdmin, noKeyRevocation, func(g *grant.Grant) { g.GrantID = "UUUUUUUUUUUUUUUUUUUUUUUUUU" })
	p := newPasskey(t)
	f.log = f.log.with()
	f.log.entries[1].Alg, f.log.entries[1].PublicKey = sig.WebAuthn, p.public
	f.bundle.Signatures = []sig.Envelope{p.sign(t, sig.PurposeGrant, f.bundle.Issue.Entry.GrantDigest, flags)}
	f.bundle = f.log.build(t, f)
	var err error
	if f.wire, err = f.bundle.Canonical(); err != nil {
		t.Fatal(err)
	}
	f.policy.RevocationStatus = f.log.status(t, fixtureTime)
	f.policy.WebAuthn = sig.WebAuthnPolicy{RPID: passkeyRPID, Origins: []string{passkeyOrigin}}
	return f
}

func hasReason(v Verdict, reason Reason) bool { return slices.Contains(v.Reasons, reason) }
