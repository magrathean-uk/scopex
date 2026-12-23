package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

func (c *command) keygen(kind string) handler {
	return func(_ context.Context, args []string) (int, error) {
		f := flags("keygen " + kind)
		privatePath := f.String("private", "", newFile("private key"))
		publicPath := f.String("public", "", newFile("public key")+" It must differ from -private.")
		origin := f.String("origin", localOrigin, "Log origin for a signed-note key (keygen log only). Default: "+localOrigin+".")
		if err := c.parse(f, args); err != nil {
			return 2, err
		}
		if !available(*privatePath) || !available(*publicPath) || filepath.Clean(*privatePath) == filepath.Clean(*publicPath) {
			return 2, errors.New("choose two distinct, unused key files")
		}
		var private, public string
		if kind == "log" {
			var err error
			private, public, err = tlog.GenerateKey(*origin)
			if err != nil {
				return 2, err
			}
		} else {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return 2, errors.New("key generation failed")
			}
			private = base64.StdEncoding.EncodeToString(priv)
			public = base64.StdEncoding.EncodeToString(pub)
		}
		if err := writeFile(*privatePath, []byte(private+"\n"), 0o600); err != nil {
			return 2, err
		}
		if err := writeFile(*publicPath, []byte(public+"\n"), 0o644); err != nil {
			return 2, err
		}
		return 0, c.output(map[string]string{"kind": kind, "public_key": public}, "key generated")
	}
}

func decodeKey(data []byte, size int) ([]byte, error) {
	encoded := strings.TrimSpace(string(data))
	value, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(value) != size || base64.StdEncoding.EncodeToString(value) != encoded {
		return nil, errors.New("invalid key encoding")
	}
	return value, nil
}

func privateBytes(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		(runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("private key must be a private regular file")
	}
	return readFile(path, 512)
}

func privateEd(path string) (ed25519.PrivateKey, error) {
	raw, err := privateBytes(path)
	if err != nil {
		return nil, err
	}
	key, err := decodeKey(raw, ed25519.PrivateKeySize)
	return ed25519.PrivateKey(key), err
}

func publicEd(path string) (ed25519.PublicKey, error) {
	raw, err := readFile(path, 512)
	if err != nil {
		return nil, err
	}
	key, err := decodeKey(raw, ed25519.PublicKeySize)
	if err != nil || !sig.ValidEd25519PublicKey(key) {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return ed25519.PublicKey(key), nil
}

func (c *command) orgAdd(ctx context.Context, args []string) (int, error) {
	f := flags("org add")
	path := f.String("db", localDatabase, descDBCreated)
	id := f.String("org", "", descOrg)
	domainList := f.String("domains", "", "Comma-separated verified domains.")
	method := f.String("method", string(tlog.OIDCTenant), descMethods)
	evidenceFile := f.String("evidence", "", "Private identity evidence `file`. Not allowed with -evidence-digest.")
	evidenceDigest := f.String("evidence-digest", "", "Padded base64 SHA-256 `digest` of the evidence, instead of -evidence.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	domains, err := grant.NormalizeDomains(strings.Split(*domainList, ","))
	if err != nil {
		return 2, err
	}
	methodType := tlog.IdentityMethod(*method)
	level := map[tlog.IdentityMethod]tlog.IdentityLevel{
		tlog.OIDCTenant: tlog.Tenant, tlog.DNS: tlog.DomainControl, tlog.ESeal: tlog.Qualified,
	}[methodType]
	var evidence []byte
	var digest canon.Digest
	switch {
	case *evidenceFile != "" && *evidenceDigest == "":
		evidence, err = readFile(*evidenceFile, store.MaxEvidenceBytes)
		if err != nil {
			return 2, err
		}
		if len(evidence) == 0 {
			return 2, errors.New("identity evidence file is empty")
		}
		digest = canon.Sum(evidence)
	case *evidenceFile == "" && *evidenceDigest != "":
		raw, err := decodeKey([]byte(*evidenceDigest), len(digest))
		if err != nil {
			return 2, errors.New("invalid evidence commitment")
		}
		digest = canon.Digest(raw)
	default:
		return 2, errors.New("specify one identity evidence file or evidence commitment")
	}
	entry := tlog.Entry{Type: tlog.OrgRegister, OrgID: *id, Domains: domains, Method: methodType,
		Level: level, EvidenceDigest: digest}
	if err := entry.Validate(); err != nil {
		return 2, err
	}
	created := available(*path)
	db, err := store.OpenSQLite(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	if created {
		full, err := filepath.Abs(*path)
		if err != nil {
			full = *path
		}
		fmt.Fprintf(c.err, "new database created: %s\n", full)
	}
	var index int64
	err = db.Update(ctx, func(w store.Writer) error {
		index, err = w.RegisterOrg(entry, evidence)
		return err
	})
	if err != nil {
		return 2, err
	}
	return 0, c.output(resultIndex(index), fmt.Sprintf("organisation registered at leaf %d", index))
}

func (c *command) keyAdd(ctx context.Context, args []string) (int, error) {
	f := flags("key add")
	path := f.String("db", localDatabase, descDBExisting)
	org := f.String("org", "", descOrg)
	keyID := f.String("key-id", "", descSignerKey)
	publicPath := f.String("public", "", "Public key `file`: an Ed25519 key, or a binary COSE key with -alg webauthn.")
	alg := f.String("alg", string(sig.Ed25519), descAlgs)
	assurance := f.String("assurance", string(tlog.IDPMember), descAssurance)
	role := f.String("role", "", "Public signer role `title`.")
	rawAt := f.String("at", "", "Enrolment `time` in RFC 3339. Default: now. Must not be in the future.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	level := tlog.SignerAssurance(*assurance)
	if level != tlog.IDPAdmin && level != tlog.IDPMember && level != tlog.SignerDomainControl {
		return 2, flagError(f, "assurance", fmt.Sprintf("must be %s, %s or %s",
			tlog.IDPAdmin, tlog.IDPMember, tlog.SignerDomainControl))
	}
	at, err := eventTime(*rawAt)
	if err != nil {
		return 2, err
	}
	var public []byte
	switch sig.Algorithm(*alg) {
	case sig.Ed25519:
		public, err = publicEd(*publicPath)
	case sig.WebAuthn:
		public, err = readFile(*publicPath, 256)
	default:
		return 2, errors.New("unknown signing algorithm")
	}
	if err != nil {
		return 2, err
	}
	entry := tlog.Entry{Type: tlog.KeyAdd, OrgID: *org, KeyID: *keyID, PublicKey: public,
		Alg: sig.Algorithm(*alg), Assurance: level, RoleTitle: *role, AddedAt: at}
	if err := entry.Validate(); err != nil {
		return 2, err
	}
	db, err := openExisting(ctx, *path)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	var index int64
	err = db.Update(ctx, func(w store.Writer) error {
		index, err = w.AddKey(entry)
		return err
	})
	if err != nil {
		return 2, err
	}
	if level == tlog.IDPMember {
		fmt.Fprintf(c.err, "note: grants signed by %s keys, alone or with others, verify as valid-with-warnings at best\n", tlog.IDPMember)
	}
	return 0, c.output(resultIndex(index), fmt.Sprintf("key enrolled at leaf %d", index))
}

func (c *command) keyRevoke(ctx context.Context, args []string) (int, error) {
	f := flags("key revoke")
	path := f.String("db", localDatabase, descDBExisting)
	org := f.String("org", "", descOrg)
	keyID := f.String("key-id", "", descSignerKey)
	rawAt := f.String("at", "", descRevokeAt)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	at, err := eventTime(*rawAt)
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
		key, err := w.Key(*org, *keyID)
		if err != nil {
			return err
		}
		entry := key.Entry
		entry.Type, entry.RevokedAt = tlog.KeyRevoke, at
		index, err = w.RevokeKey(entry)
		return err
	})
	if err != nil {
		return 2, err
	}
	return 0, c.output(resultIndex(index), fmt.Sprintf("key revoked at leaf %d", index))
}

const keygenOutput = "Final outcome: 'key generated' on standard output. The private key is written to " +
	"-private with owner-only permissions and the public key to -public. The private key is never " +
	"printed.\n" +
	"With --json the key kind and the public key are printed as JSON." + windowsNote

func init() {
	addHelp(map[string]cmdHelp{
		"keygen signer": {summary: "Generate an Ed25519 key pair for a grant signer.", output: keygenOutput},
		"keygen tester": {summary: "Generate an Ed25519 key pair for a tester.", output: keygenOutput},
		"keygen log":    {summary: "Generate a signed-note key pair for the transparency log.", output: keygenOutput},
		"org add": {
			summary: "Register an organisation, its verified domains and its identity evidence in the log. " +
				"Use -evidence or -evidence-digest, not both.",
			output: "Final outcome: 'organisation registered at leaf N' on standard output. " + leafNote +
				"\nWith --json the leaf number is printed as JSON." + windowsNote,
		},
		"key add": {
			summary: "Enrol a signer's public key for an organisation. The database must already exist.",
			output: "Final outcome: 'key enrolled at leaf N' on standard output. " + leafNote +
				"\nFor an " + string(tlog.IDPMember) + " key, standard error says what that level means for verification.",
		},
		"key revoke": {
			summary: "Revoke an enrolled signer key. The database must already exist.",
			output:  "Final outcome: 'key revoked at leaf N' on standard output. " + leafNote,
		},
	})
}
