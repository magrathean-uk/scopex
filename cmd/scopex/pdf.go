package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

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
	serverURL := f.String("server-url", "", "HTTPS origin `URL` of the scopexd server. The letter prints it in its command, so that a reader can check revocation. Default: none, and the letter then says that it cannot be confirmed offline.")
	verifyURL := f.String("verify-url", "", "HTTPS `URL` of the page to check the letter on. Default: the page /verify of -server-url, or none without that flag.")
	logPublicKey := f.String("log-public-key", "", descLogPublic+" Checks the bundle before the letter is built. Default: none, so nothing is verified.")
	origin := f.String("origin", "", descPinnedOrig)
	rpID := f.String("rp-id", "", descRP)
	userVerification := f.Bool("require-user-verification", true, descVerifyPasskey)
	var origins stringsFlag
	f.Var(&origins, "allowed-origin", descOrigins)
	if err := c.parsePDF(f, args, input); err != nil {
		return 2, err
	}
	if err := refuseEmpty(f, "bundle"); err != nil {
		return 2, err
	}
	if *logPublicKey == "" && (*origin != "" || *rpID != "" || len(origins) != 0) {
		return 2, errors.New("--origin, --rp-id and --allowed-origin need --log-public-key, without which nothing is verified")
	}
	server := ""
	if *serverURL != "" {
		client, err := parseServerURL(f, *serverURL)
		if err != nil {
			return 2, err
		}
		server = client.Origin()
	}
	wire, err := readFile(*input, pdfcarrier.MaxBundleBytes)
	if err != nil {
		return 2, err
	}
	note := "bundle not verified: its signatures and log proofs were not checked, give --log-public-key to check them"
	if *logPublicKey != "" {
		key, name, err := logTrust(*logPublicKey, *origin)
		if err != nil {
			return 2, err
		}
		verdict, err := authenticateBundle(ctx, wire, verify.Policy{LogOrigin: name, LogVerifierKey: key,
			WebAuthn: sig.WebAuthnPolicy{RPID: *rpID, Origins: origins, RequireUserVerification: *userVerification}})
		if err != nil {
			return 2, err
		}
		note = "bundle verified: its signatures and log proofs are good, revocation was not checked"
		if verdict.Status == verify.Expired {
			note += "; the window of the grant has already ended"
		}
	}
	pdf, err := pdfcarrier.BuildWithServer(ctx, wire, server, *verifyURL)
	if err != nil {
		return 2, err
	}
	if err := writeFile(*out, pdf, 0o600); err != nil {
		return 2, err
	}
	if !c.json {
		fmt.Fprintln(c.err, note)
	}
	return 0, c.output(map[string]any{"attachment": pdfcarrier.AttachmentName, "bundle_verified": *logPublicKey != ""}, "PDF built")
}

// authenticateBundle refuses a bundle that the verifier does not find authentic.
// It names no target, because the verifier looks at the target only once the
// grant is proved. Text from the grant in the verdict shows that it got there.
func authenticateBundle(ctx context.Context, wire []byte, policy verify.Policy) (verify.Verdict, error) {
	verdict := verify.VerifyBytes(ctx, wire, "", time.Now(), policy, nil)
	if verdict.Status == verify.Invalid || verdict.Untrusted == nil {
		codes := make([]string, 0, len(verdict.Reasons))
		for _, reason := range verdict.Reasons {
			codes = append(codes, string(reason))
		}
		hint := ""
		if slices.Contains(verdict.Reasons, verify.PolicyInvalid) {
			hint = "; a passkey signature needs --rp-id and --allowed-origin"
		}
		return verdict, fmt.Errorf("no PDF written, the bundle does not verify: %s (reason codes: %s)%s",
			verdict.Status, strings.Join(codes, ", "), hint)
	}
	return verdict, nil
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
	v := newVerifyFlags(f)
	if err := c.parsePDF(f, args, input); err != nil {
		return 2, err
	}
	if err := v.check("pdf"); err != nil {
		return 2, err
	}
	wire, err := readPDF(ctx, *input)
	if err != nil {
		return 2, err
	}
	return c.verifyWire(ctx, wire, v)
}

// pdfTimeout ends the work on a PDF that was made to keep the parser busy. A
// letter takes milliseconds.
const pdfTimeout = 5 * time.Second

func readPDF(ctx context.Context, path string) ([]byte, error) {
	pdf, err := readFile(path, pdfcarrier.MaxPDFBytes)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, pdfTimeout)
	defer cancel()
	wire, err := pdfcarrier.Extract(ctx, pdf)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, errors.New("reading the PDF took too long: it is damaged or was made to do that")
	}
	return wire, err
}

func init() {
	addHelp(map[string]cmdHelp{
		"pdf build": {
			synopsis: "[BUNDLE] [flags]",
			summary: "Build a PDF that carries a bundle. BUNDLE, if given, must come first and replaces -bundle. " +
				"With -log-public-key the bundle is verified first and a bundle that does not verify is refused. " +
				"Without it nothing is verified. The letter prints Latin, Greek and Cyrillic text. Any other " +
				"character, for example Japanese or Arabic, is printed as its code, such as U+4E2D; the attached bundle keeps the original. " +
				"With -server-url the letter also names the page of that server on which a reader without this program can check it.",
			output: "Final outcome: 'PDF built' on standard output. The PDF is written to -out. " +
				"Standard error says whether the bundle was verified. If the bundle does not verify, no PDF is written, " +
				"the exit status is 2 and standard error gives the reason codes.\n" +
				"With --json the attachment name and bundle_verified (true or false) are printed as JSON.",
		},
		"pdf extract": {
			synopsis: "[FILE] [flags]",
			summary:  "Extract the bundle carried by a PDF. FILE, if given, must come first and replaces -pdf.",
			output: "Final outcome: 'Bundle extracted' on standard output. The bundle is written to -out.\n" +
				"With --json the attachment name is printed as JSON.",
		},
		"pdf verify": {
			synopsis: "[FILE] [flags]",
			summary: "Verify the bundle carried by a PDF and report whether it authorises a target. " +
				"FILE, if given, must come first and replaces -pdf. The PDF text is not trusted; only the bundle is checked.",
			output: fmt.Sprintf(verifyResult, verdictWords),
		},
	})
}
