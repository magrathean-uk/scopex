package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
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

func readPDF(ctx context.Context, path string) ([]byte, error) {
	pdf, err := readFile(path, pdfcarrier.MaxPDFBytes)
	if err != nil {
		return nil, err
	}
	return pdfcarrier.Extract(ctx, pdf)
}

func init() {
	addHelp(map[string]cmdHelp{
		"pdf build": {
			synopsis: "[BUNDLE] [flags]",
			summary:  "Build a PDF that carries a bundle. BUNDLE, if given, must come first and replaces -bundle.",
			output: "Final outcome: 'PDF built' on standard output. The PDF is written to -out.\n" +
				"With --json the attachment name is printed as JSON.",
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
			output: fmt.Sprintf(verifyOutput, verdictWords),
		},
	})
}
