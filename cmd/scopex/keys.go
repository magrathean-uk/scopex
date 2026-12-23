package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
	"github.com/magrathean-uk/scopex/internal/verify"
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
		if err := checkOutput(f, "private", *privatePath, true); err != nil {
			return 2, err
		}
		if err := checkOutput(f, "public", *publicPath, false); err != nil {
			return 2, err
		}
		if filepath.Clean(*privatePath) == filepath.Clean(*publicPath) {
			return 2, flagError(f, "public", "must differ from -private")
		}
		var private, public, fingerprint string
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
			digest, err := sig.KeyFingerprint(sig.Ed25519, pub)
			if err != nil {
				return 2, err
			}
			fingerprint = base64.StdEncoding.EncodeToString(digest[:])
		}
		if err := writeFile(*privatePath, []byte(private+"\n"), 0o600); err != nil {
			return 2, err
		}
		if err := writeFile(*publicPath, []byte(public+"\n"), 0o644); err != nil {
			// Nobody can use a private key whose public half was never written.
			if removeErr := os.Remove(*privatePath); removeErr != nil {
				return 2, fmt.Errorf("the public key file was not written (%w), and the new file given with -private could not be removed (%v); delete it yourself",
					err, cause(removeErr))
			}
			return 2, fmt.Errorf("the public key file was not written, so the new private key file was removed again: %w", err)
		}
		if goos == "windows" {
			fmt.Fprintln(c.err, "warning: Windows gives the private key file no owner-only protection; it keeps the access rights of its folder, so keep it in a private one")
		}
		result := map[string]string{"kind": kind, "public_key": public}
		plain := "key generated"
		if fingerprint != "" {
			result["fingerprint"] = fingerprint
			plain += "\nfingerprint: " + fingerprint
		}
		return 0, c.output(result, plain)
	}
}

func (c *command) keyFingerprint(_ context.Context, args []string) (int, error) {
	f := flags("key fingerprint")
	publicPath := f.String("public", "", descPublicKey)
	alg := f.String("alg", string(sig.Ed25519), descAlgs)
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	public, err := publicKey(f, *publicPath, *alg)
	if err != nil {
		return 2, err
	}
	digest, err := sig.KeyFingerprint(sig.Algorithm(*alg), public)
	if err != nil {
		return 2, err
	}
	fingerprint := base64.StdEncoding.EncodeToString(digest[:])
	record := verify.DNSKeyRecordPrefix + fingerprint
	return 0, c.output(map[string]string{"fingerprint": fingerprint, "txt_record": record},
		fingerprint+"\nTXT record for _scopex.<domain>: "+record)
}

// publicKey reads the key file named by the -public flag for an algorithm.
func publicKey(f *flag.FlagSet, path, alg string) ([]byte, error) {
	if err := flagsRequired(f, "public"); err != nil {
		return nil, err
	}
	switch sig.Algorithm(alg) {
	case sig.Ed25519:
		return publicEd(path)
	case sig.WebAuthn:
		return readFile(path, 256)
	}
	return nil, flagError(f, "alg", fmt.Sprintf("must be %s or %s", sig.Ed25519, sig.WebAuthn))
}

// keyProve answers the challenge that scopexd sets before it enrols a raw key.
func (c *command) keyProve(_ context.Context, args []string) (int, error) {
	f := flags("key prove")
	keyPath := f.String("key", "", descEd25519Key+" Required.")
	optionsPath := f.String("options", "", "The server's enrolment options `file`, which holds the challenge. Required.")
	org := f.String("org", "", descOrg)
	origin := f.String("origin", "", descServer)
	out := f.String("out", "", newFile("request body")+" Required.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "key", "options", "org", "origin"); err != nil {
		return 2, err
	}
	if err := serverOrigin(f, "origin", *origin); err != nil {
		return 2, err
	}
	if !grant.ValidID(*org) {
		return 2, flagError(f, "org", "is not an organisation ID")
	}
	if err := checkOutput(f, "out", *out, false); err != nil {
		return 2, err
	}
	options, err := readAnswer(*optionsPath)
	if err != nil {
		return 2, err
	}
	var ceremony string
	if err := options.field("ceremony_id", &ceremony); err != nil {
		return 2, err
	}
	challenge, err := options.challenge("challenge")
	if err != nil {
		return 2, err
	}
	private, err := privateEd(*keyPath)
	if err != nil {
		return 2, err
	}
	public := private.Public().(ed25519.PublicKey)
	body, err := canon.Marshal(map[string]any{"ceremony_id": ceremony, "public_key": []byte(public),
		"signature": ed25519.Sign(private, sig.EnrolmentMessage(*origin, *org, challenge, public))})
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, body, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]string{"org_id": *org}, "key proof written")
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
		(goos != "windows" && info.Mode().Perm()&0o077 != 0) {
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
	path := f.String("db", localDatabase, "SQLite database `file`. Default: "+localDatabase+". It must exist, unless -create is given.")
	create := f.Bool("create", false, "Start a new log: create the database, which must not exist yet. Its full path is printed on standard error. Default: off.")
	id := f.String("org", "", descOrg)
	domainList := f.String("domains", "", "Comma-separated domains that the organisation proved to you. Required.")
	method := f.String("method", string(tlog.OIDCTenant), descMethods)
	evidenceFile := f.String("evidence", "", "Private identity evidence `file`. Not allowed with -evidence-digest.")
	evidenceDigest := f.String("evidence-digest", "", "Padded base64 SHA-256 `digest` of the evidence, instead of -evidence.")
	if err := c.parse(f, args); err != nil {
		return 2, err
	}
	if err := flagsRequired(f, "org", "domains"); err != nil {
		return 2, err
	}
	domains, err := grant.NormalizeDomains(strings.Split(*domainList, ","))
	if err != nil {
		return 2, err
	}
	// An electronic seal gives the highest level in the log. It is refused as
	// long as no code here can check one.
	methodType := tlog.IdentityMethod(*method)
	level := map[tlog.IdentityMethod]tlog.IdentityLevel{
		tlog.OIDCTenant: tlog.Tenant, tlog.DNS: tlog.DomainControl,
	}[methodType]
	switch {
	case methodType == tlog.ESeal:
		return 2, flagError(f, "method", fmt.Sprintf("cannot be %s yet, because Scopex cannot check a seal", tlog.ESeal))
	case level == "":
		return 2, flagError(f, "method", fmt.Sprintf("must be %s or %s", tlog.OIDCTenant, tlog.DNS))
	}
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
	mode := store.Existing
	if *create {
		mode = store.Create
	}
	if methodType == tlog.DNS {
		fmt.Fprintf(c.err, "note: this command looks up no DNS record; the log states the level %s on your word\n", level)
	}
	var index int64
	err = c.appendLog(ctx, *path, mode, func(w store.Writer) (store.Checkpoint, error) {
		index, err = w.RegisterOrg(entry, evidence)
		return store.Checkpoint{}, err
	})
	if errors.Is(err, store.ErrConflict) {
		return 2, fmt.Errorf("an organisation with this ID or one of these domains is already in the log: %w", err)
	}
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
	publicPath := f.String("public", "", descPublicKey)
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
	if err := flagsRequired(f, "org", "key-id"); err != nil {
		return 2, err
	}
	at, err := eventTime(*rawAt)
	if err != nil {
		return 2, err
	}
	public, err := publicKey(f, *publicPath, *alg)
	if err != nil {
		return 2, err
	}
	entry := tlog.Entry{Type: tlog.KeyAdd, OrgID: *org, KeyID: *keyID, PublicKey: public,
		Alg: sig.Algorithm(*alg), Assurance: level, RoleTitle: *role, AddedAt: at}
	if err := entry.Validate(); err != nil {
		return 2, err
	}
	var index int64
	err = c.appendLog(ctx, *path, store.Existing, func(w store.Writer) (store.Checkpoint, error) {
		index, err = w.AddKey(entry)
		return store.Checkpoint{}, err
	})
	if err != nil {
		return 2, err
	}
	if level == tlog.IDPMember {
		fmt.Fprintf(c.err, "note: %s keys are not strong signers; a grant without enough strong ones verifies as valid-with-warnings at best\n", tlog.IDPMember)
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
	if err := flagsRequired(f, "org", "key-id"); err != nil {
		return 2, err
	}
	at, err := eventTime(*rawAt)
	if err != nil {
		return 2, err
	}
	var index int64
	err = c.appendLog(ctx, *path, store.Existing, func(w store.Writer) (store.Checkpoint, error) {
		key, err := w.Key(*org, *keyID)
		if err != nil {
			return store.Checkpoint{}, err
		}
		entry := key.Entry
		entry.Type, entry.RevokedAt = tlog.KeyRevoke, at
		index, err = w.RevokeKey(entry)
		return store.Checkpoint{}, err
	})
	if err != nil {
		return 2, err
	}
	return 0, c.output(resultIndex(index), fmt.Sprintf("key revoked at leaf %d", index))
}

const descPublicKey = "Public key `file`: an Ed25519 key, or a binary COSE key with -alg webauthn. Required."

const keygenOutput = "Final outcome: 'key generated' on standard output. The private key is written to " +
	"-private with owner-only permissions and the public key to -public. The private key is never " +
	"printed. If the public key file cannot be written, the private key file is removed again.\n" +
	"With --json the key kind and the public key are printed as JSON."

const keypairOutput = keygenOutput + "\nA second line, and the JSON, give the fingerprint of the key: padded base64 of the SHA-256 " +
	"of the public key. An organisation allows a tester by it, and a DNS record names a signer by it."

const uncovered = "\nStandard error reminds you to run 'scopex log checkpoint': until then no signed checkpoint covers the entry."

const oneWriter = " The command is refused while scopexd or another command holds the log for writing."

func init() {
	addHelp(map[string]cmdHelp{
		"keygen signer": {summary: "Generate an Ed25519 key pair for a grant signer.", output: keypairOutput + windowsNote},
		"keygen tester": {summary: "Generate an Ed25519 key pair for a tester.", output: keypairOutput + windowsNote},
		"keygen log":    {summary: "Generate a signed-note key pair for the transparency log.", output: keygenOutput + windowsNote},
		"org add": {
			summary: "Register an organisation, its domains and its identity evidence in the log. " +
				"Use -evidence or -evidence-digest, not both. Each domain belongs to one organisation only." + oneWriter,
			output: "Final outcome: 'organisation registered at leaf N' on standard output. " + leafNote +
				uncovered + "\nWith --json the leaf number is printed as JSON." + windowsNote,
		},
		"key add": {
			summary: "Enrol a signer's public key for an organisation. The database must already exist." + oneWriter,
			output: "Final outcome: 'key enrolled at leaf N' on standard output. " + leafNote + uncovered +
				"\nFor an " + string(tlog.IDPMember) + " key, standard error says what that level means for verification.",
		},
		"key revoke": {
			summary: "Revoke an enrolled signer key. The database must already exist." + oneWriter,
			output:  "Final outcome: 'key revoked at leaf N' on standard output. " + leafNote + uncovered,
		},
		"key fingerprint": {
			summary: "Print the fingerprint of a public key and the DNS record that names it.",
			output: "The first line of standard output is the fingerprint alone, in padded base64. The second line is the " +
				"TXT record to publish at _scopex.<domain>, so that -dns-check finds the key.\n" +
				"With --json both are printed as JSON.",
		},
		"key prove": {
			summary: "Prove to scopexd that you hold a signer key, so that it enrols the key. The private key stays here: " +
				"only the public key and a signature go into the file. The signature is good for this server, organisation and challenge only.",
			output: "Final outcome: 'key proof written' on standard output. The file given with -out holds the JSON body for the server's enrolment route.",
		},
	})
}
