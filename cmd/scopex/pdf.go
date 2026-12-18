package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/verify"
)

func init() {
	extraCommands["pdf build"] = func(c *command) handler { return c.pdfBuild }
	extraCommands["pdf extract"] = func(c *command) handler { return c.pdfExtract }
	extraCommands["pdf verify"] = func(c *command) handler { return c.pdfVerify }
}

// Accept a leading file as well as the named flag used by the rest of the CLI.
func (c *command) parsePDF(f *flag.FlagSet, args []string, input *string) error {
	var positional string
	if len(args) != 0 && !strings.HasPrefix(args[0], "-") {
		positional, args = args[0], args[1:]
	}
	if err := c.parse(f, args); err != nil {
		return err
	}
	if positional != "" {
		if *input != "" {
			return errors.New("supply the input file once")
		}
		*input = positional
	}
	return nil
}

func (c *command) pdfBuild(ctx context.Context, args []string) (int, error) {
	f := flags("pdf build")
	input := f.String("bundle", "", "Input bundle JSON `file`, or give BUNDLE first.")
	out := f.String("out", "", newFile("PDF"))
	verifyURL := f.String("verify-url", "", "HTTPS verification `URL` to print in the PDF. Default: none.")
	if err := c.parsePDF(f, args, input); err != nil {
		return 2, err
	}
	wire, err := readFile(*input, pdfcarrier.MaxBundleBytes)
	if err != nil {
		return 2, err
	}
	pdf, err := pdfcarrier.Build(ctx, wire, *verifyURL)
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, pdf, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]string{"attachment": pdfcarrier.AttachmentName}, "PDF built")
}

func (c *command) pdfExtract(ctx context.Context, args []string) (int, error) {
	f := flags("pdf extract")
	input := f.String("pdf", "", "Input PDF `file`, or give FILE first.")
	out := f.String("out", "", newFile("bundle JSON"))
	if err := c.parsePDF(f, args, input); err != nil {
		return 2, err
	}
	wire, err := readPDF(ctx, *input)
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, wire, 0o600); err != nil {
		return 2, err
	}
	return 0, c.output(map[string]string{"attachment": pdfcarrier.AttachmentName}, "Bundle extracted")
}

func (c *command) pdfVerify(ctx context.Context, args []string) (int, error) {
	f := flags("pdf verify")
	input := f.String("pdf", "", "Input PDF `file`, or give FILE first.")
	target := f.String("target", "", descTarget+" Required.")
	public := f.String("log-public-key", "", descLogPublic)
	origin := f.String("origin", localOrigin, descExpectOrig)
	rawAt := f.String("at", "", descEvalTime)
	dbPath := f.String("db", "", "SQLite database `file` for live revocation checks. Default: none, so no live check.")
	age := f.Duration("max-checkpoint-age", 0, descMaxAge)
	minimum := f.Int("minimum-signers", 0, descMinSigners)
	strong := f.Bool("require-strong-signers", false, descStrong)
	rp := f.String("rp-id", "", descRP)
	activity := f.String("activity", "", descActivity)
	dnsCheck := f.Bool("dns-check", false, descDNS)
	independent := f.Bool("require-independent-identity", false, descIndep)
	var origins stringsFlag
	f.Var(&origins, "allowed-origin", descOrigins)
	if err := c.parsePDF(f, args, input); err != nil {
		return 2, err
	}
	if *target == "" {
		return 2, errors.New("target is required")
	}
	wire, err := readPDF(ctx, *input)
	if err != nil {
		return 2, err
	}
	at, err := instant(*rawAt, time.Now())
	if err != nil {
		return 2, err
	}
	policy := verify.Policy{
		LogOrigin: *origin, MaxCheckpointAge: *age, MinimumSigners: *minimum,
		RequireStrongSigners: *strong, WebAuthn: sig.WebAuthnPolicy{RPID: *rp, Origins: origins},
		Activity: grant.Activity(*activity), RequireIndependentIdentity: *independent,
	}
	if *dnsCheck {
		policy.KeyIdentity = verify.DNSIdentity{Resolver: net.DefaultResolver, Timeout: verify.DefaultDNSTimeout}
	}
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
		live := dbRevocations{db}
		policy.Revocations, policy.KeyRevocations = live, live
	}
	verdict := verify.VerifyBytes(ctx, wire, *target, at, policy, nil)
	if err := c.output(verdict, string(verdict.Status)); err != nil {
		return 2, err
	}
	if verdict.Status != verify.Valid {
		return 1, nil
	}
	return 0, nil
}

func readPDF(ctx context.Context, path string) ([]byte, error) {
	pdf, err := readFile(path, pdfcarrier.MaxPDFBytes)
	if err != nil {
		return nil, err
	}
	return pdfcarrier.Extract(ctx, pdf)
}
