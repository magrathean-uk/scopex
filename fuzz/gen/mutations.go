package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/sig"
)

// mutations returns near-valid variants of a canonical bundle: each is one small,
// plausible tampering. They give the fuzzer starting points just across the
// accept/reject boundary of the decoder and the verifier. The answer that each
// one has to get is in harness/harness_test.go.
func mutations(wire []byte) map[string][]byte {
	out := map[string][]byte{}
	replaceFirst := func(name string, re string, edit func([]byte) []byte) {
		r := regexp.MustCompile(re)
		loc := r.FindIndex(wire)
		if loc == nil {
			return
		}
		m := bytes.Clone(wire[:loc[0]])
		m = append(m, edit(wire[loc[0]:loc[1]])...)
		m = append(m, wire[loc[1]:]...)
		out[name] = m
	}
	replaceWith := func(name, re, text string) {
		replaceFirst(name, re, func([]byte) []byte { return []byte(text) })
	}
	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		i := len(b) / 2
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return b
	}
	replaceFirst("sig-flipped", `"sig":"[A-Za-z0-9+/=]+"`, flip)
	replaceWith("notes-edited", `"notes":"[^"]*"`, `"notes":"edited"`)
	replaceWith("version-2", `"v":1`, `"v":2`)
	replaceFirst("checkpoint-flipped", `log\.example\.test/scopex [A-Za-z0-9+/=]+`, flip) // the log's signature
	replaceWith("checkpoint-redated", `scopex-timestamp 2026-12-05T12:00:00Z`, `scopex-timestamp 2026-12-05T12:01:00Z`)
	replaceFirst("window-widened", `"not_after":"20[0-9]{2}`, func(b []byte) []byte {
		return append(bytes.Clone(b[:len(b)-4]), "2099"...)
	})
	replaceWith("window-extended", `"not_after":"2026-12`, `"not_after":"2027-01`)
	replaceFirst("tester-key-flipped", `"public_key":"[A-Za-z0-9+/=]+"`, flip)
	replaceWith("domain-widened", `"domain":"\*\.example\.test"`, `"domain":"*.test"`)
	replaceWith("exclusion-removed", `"exclusions":\[\{[^\]]*\]`, `"exclusions":[]`)
	replaceWith("org-id-changed", `"org_id":"example-org"`, `"org_id":"example-orh"`)
	replaceWith("activity-added", `"activities":\["recon"\]`, `"activities":["dos","recon"]`)
	replaceWith("signature-key-id", `"key_id":"signer-1"`, `"key_id":"signer-9"`)
	replaceFirst("proof-index", `"index":[0-9]+`, func(b []byte) []byte {
		n, _ := strconv.Atoi(string(b[len(`"index":`):]))
		return []byte(fmt.Sprintf(`"index":%d`, n+1))
	})
	// The signatures do not cover these, only the inclusion proofs do.
	replaceWith("org-level-raised", `"level":"tenant","method":"oidc-tenant"`, `"level":"qualified","method":"eseal"`)
	replaceWith("issue-signers-edited", `"signer_key_ids":\["signer-1"\]`, `"signer_key_ids":["signer-1","signer-2"]`)
	replaceWith("key-revocation-redated", `"revoked_at":"2026-12-05T11:55:00Z"`, `"revoked_at":"2026-12-05T11:59:00Z"`)
	// The enrolment and the revocation of a key have to agree, so both are raised.
	if member := []byte(`"assurance":"idp-member"`); bytes.Contains(wire, member) {
		out["assurance-raised"] = bytes.ReplaceAll(wire, member, []byte(`"assurance":"idp-admin"`))
	}
	// Nothing in a bundle proves that a key was not revoked, so leaving this out must stay harmless.
	replaceWith("key-revocation-removed", `,"revocation":\{"entry":\{[^}]*\},"proof":\{[^}]*\}\}`, "")
	out["trailing-newline"] = append(bytes.Clone(wire), '\n')
	out["duplicate-v"] = append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"v":1}`)...)
	out["unknown-member"] = append(bytes.Clone(wire[:len(wire)-1]), []byte(`,"x":1}`)...)
	out["truncated"] = bytes.Clone(wire[:len(wire)/2])
	return out
}

// resigned replaces the signature of the golden bundle by one that the genuine
// key made over the genuine digest, but not for a grant.
func resigned(golden []byte, purpose sig.Purpose) ([]byte, error) {
	return tampered(golden, func(b *bundle.Bundle, digest canon.Digest) {
		b.Signatures[0].Signature = ed25519.Sign(seedKey(2), purpose.Message(digest))
	})
}

func tampered(wire []byte, change func(*bundle.Bundle, canon.Digest)) ([]byte, error) {
	b, digest, err := bundle.DecodeWithDigest(wire)
	if err != nil {
		return nil, err
	}
	change(&b, digest)
	return b.Canonical()
}

func prettify(wire []byte) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, wire, "", "  "); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// pdfEdgeCases builds carriers that stress the structure checks of the extractor.
func pdfEdgeCases(c carrier) map[string][]byte {
	return map[string][]byte{
		"startxref-only":     []byte("%PDF-1.7\nstartxref\n9\n%%EOF"),
		"empty-xref":         []byte("%PDF-2.0\nxref\n0 1\n0000000000 65535 f \ntrailer<</Size 1/Root 1 0 R>>\nstartxref\n9\n%%EOF"),
		"header-only":        []byte("%PDF-2.0\n"),
		"objstm-xrefstm":     c.streams(),
		"incremental-update": c.updated(),
	}
}
