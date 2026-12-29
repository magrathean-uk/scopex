package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/remote"
	"github.com/magrathean-uk/scopex/internal/verify"
)

const (
	maxTargetBytes = 4096
	maxPathBytes   = 4096
	maxFrameBytes  = canon.MaxJSONBytes + (64 << 10)
)

const grantIDPattern = `^[A-Z2-7]{25}[AEIMQUY4]$`

var grantID = regexp.MustCompile(grantIDPattern)

const (
	inputInvalid      verify.Reason = "input_invalid"
	sourceUnavailable verify.Reason = "source_unavailable"
	carrierInvalid    verify.Reason = "carrier_invalid"
	serverMismatch    verify.Reason = "server_mismatch"
	grantIDMismatch   verify.Reason = "grant_id_mismatch"
	internalError     verify.Reason = "internal_error"
	// Why there is no tester proof. They stand beside tester_proof_required.
	testerProofUnavailable verify.Reason = "tester_proof_unavailable"
	testerProofRateLimited verify.Reason = "tester_proof_rate_limited"
	testerProofRefused     verify.Reason = "tester_proof_refused"
	testerProofClock       verify.Reason = "tester_proof_clock"
)

// ownReasons are the reason codes that this server adds to those of the verifier.
var ownReasons = []verify.Reason{inputInvalid, sourceUnavailable, carrierInvalid, serverMismatch, grantIDMismatch, internalError,
	testerProofUnavailable, testerProofRateLimited, testerProofRefused, testerProofClock}

const maxActivityBytes = 64

type input struct {
	path      string
	inline    jsontext.Value
	grantID   string
	serverURL string
	target    string
	activity  grant.Activity
}

// parseInput reads tool arguments. check_target requires both a target and an
// activity; the activity value itself is checked by the core verifier.
func parseInput(wire []byte, targetRequired, activityRequired bool) (input, bool) {
	var in input
	var values map[string]jsontext.Value
	if len(wire) > canon.MaxJSONBytes || canon.Decode(wire, &values) != nil {
		return in, false
	}
	for field, value := range values {
		if field == "bundle" {
			switch value.Kind() {
			case '{':
				in.inline = value
			case '"':
				var raw string
				if json.Unmarshal(value, &raw) != nil || len(raw) == 0 || len(raw) > canon.MaxJSONBytes {
					return in, false
				}
				in.inline = []byte(raw)
			default:
				return in, false
			}
			continue
		}
		var text string
		if value.Kind() != '"' || json.Unmarshal(value, &text) != nil || text == "" {
			return in, false
		}
		switch field {
		case "path":
			in.path = text
		case "target":
			in.target = text
		case "grant_id":
			in.grantID = text
		case "server_url":
			in.serverURL = text
		case "activity":
			in.activity = grant.Activity(text)
		default:
			return in, false
		}
	}
	if (targetRequired && in.target == "") || len(in.target) > maxTargetBytes ||
		(activityRequired && in.activity == "") || len(in.activity) > maxActivityBytes {
		return in, false
	}
	switch {
	case in.path != "":
		return in, len(in.path) <= maxPathBytes && in.inline == nil && in.grantID == "" && in.serverURL == ""
	case in.inline != nil:
		return in, in.grantID == "" && in.serverURL == ""
	default:
		return in, grantID.MatchString(in.grantID) && in.serverURL != "" && len(in.serverURL) <= remote.MaxOriginBytes
	}
}

func (s *Service) source(ctx context.Context, in input) ([]byte, verify.Reason) {
	switch {
	case in.inline != nil:
		return []byte(in.inline), ""
	case in.path != "":
		wire, pdf, err := readInput(s.root, in.path)
		if err != nil {
			return nil, sourceUnavailable
		}
		if !pdf {
			return wire, ""
		}
		// A PDF takes the place of the bundle request in CallTimeout.
		ctx, cancel := context.WithTimeout(ctx, remote.RequestTimeout)
		defer cancel()
		attachment, err := pdfcarrier.Extract(ctx, wire)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, sourceUnavailable // This says nothing about the file.
		}
		if err != nil {
			return nil, carrierInvalid
		}
		return attachment, ""
	default:
		provided, err := remote.ParseOrigin(in.serverURL)
		if err != nil || s.upstream == nil || provided != s.upstream.Origin() {
			return nil, serverMismatch
		}
		wire, err := s.upstream.bundle(ctx, in.grantID)
		if err != nil {
			return nil, sourceUnavailable
		}
		return wire, ""
	}
}

func readInput(root *os.Root, name string) ([]byte, bool, error) {
	invalid := errors.New("input is not a bounded regular file in the configured root")
	// Refuse dot-dot even when its current lexical resolution stays in the root.
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return nil, false, invalid
		}
	}
	if filepath.IsAbs(name) {
		relative, err := filepath.Rel(root.Name(), name)
		if err != nil {
			return nil, false, invalid
		}
		name = relative
	}
	if !filepath.IsLocal(name) {
		return nil, false, invalid
	}
	info, err := root.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > canon.MaxJSONBytes {
		return nil, false, invalid
	}
	f, err := openInput(root, name)
	if err != nil {
		return nil, false, invalid
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > canon.MaxJSONBytes {
		return nil, false, invalid
	}
	r := bufio.NewReader(f)
	marker, _ := r.Peek(5)
	isPDF := bytes.Equal(marker, []byte("%PDF-"))
	limit := canon.MaxJSONBytes
	if isPDF {
		limit = pdfcarrier.MaxPDFBytes
	}
	if info.Size() > int64(limit) {
		return nil, false, invalid
	}
	wire, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(wire) > limit {
		return nil, false, invalid
	}
	return wire, isPDF, nil
}
