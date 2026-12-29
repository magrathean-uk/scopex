//go:build !fuzzbuild

package harness

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/magrathean-uk/scopex/fuzz/oracle"
	"github.com/magrathean-uk/scopex/internal/pdfcarrier"
	"github.com/magrathean-uk/scopex/internal/verify"
)

var targets = map[string]func([]byte){
	"bundle_decode_verify": BundleDecodeVerify,
	"scope_match":          ScopeMatch,
	"pdfcarrier_extract":   PDFCarrierExtract,
	"extract":              Extract,
}

// The seed corpora are regression inputs: every seed must pass every oracle.
func TestSeeds(t *testing.T) {
	for target, run := range targets {
		files, err := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no seeds (%v)", target, err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(target+"/"+filepath.Base(file), func(t *testing.T) { run(data) })
		}
	}
}

type answer struct {
	status verify.Status
	reason verify.Reason
}

// seedAnswers holds what the verifier has to say about every bundle seed. The reason shows which check refused
// a tampered bundle: signatures, checkpoint and log proofs guard the same grant, so a check that no longer
// works would otherwise stay hidden behind the next one.
var seedAnswers = map[string]answer{
	"golden":               {verify.ValidWithWarnings, verify.RevocationUnchecked},
	"member-revoked-after": {verify.ValidWithWarnings, verify.KeyRevokedAfterIssuance},
	"two-signers":          {verify.ValidWithWarnings, verify.RevocationUnchecked},
	"passkey":              {verify.ValidWithWarnings, verify.RevocationUnchecked},
	"domain-control":       {verify.ValidWithWarnings, verify.SignerMemberAssurance},
	"urls-hours":           {verify.TargetNotInScope, verify.TargetUnmatched},
	"cloud-app":            {verify.TargetNotInScope, verify.TargetUnmatched},

	"empty-object":  {verify.Invalid, verify.SchemaInvalid},
	"version-only":  {verify.Invalid, verify.SchemaInvalid},
	"pretty-golden": {verify.Invalid, verify.SchemaInvalid},

	"passkey-other-origin":     {verify.Invalid, verify.SignatureInvalid},
	"passkey-other-rp":         {verify.Invalid, verify.SignatureInvalid},
	"passkey-unverified-user":  {verify.Invalid, verify.SignatureInvalid},
	"passkey-registration":     {verify.Invalid, verify.SignatureInvalid},
	"passkey-cross-origin":     {verify.Invalid, verify.SignatureInvalid},
	"passkey-top-origin":       {verify.Invalid, verify.SignatureInvalid},
	"passkey-absent-user":      {verify.Invalid, verify.SignatureInvalid},
	"passkey-backup-state":     {verify.Invalid, verify.SignatureInvalid},
	"mut-passkey-client-data":  {verify.Invalid, verify.SignatureInvalid},
	"mut-passkey-sign-count":   {verify.Invalid, verify.SignatureInvalid},
	"mut-passkey-sig-flipped":  {verify.Invalid, verify.SignatureInvalid},
	"mut-passkey-notes-edited": {verify.Invalid, verify.SignatureInvalid},

	"mut-member-revoked-after-assurance-raised":       {verify.Invalid, verify.LogProofInvalid},
	"mut-member-revoked-after-key-revocation-redated": {verify.Invalid, verify.LogProofInvalid},
	"mut-member-revoked-after-key-revocation-removed": {verify.ValidWithWarnings, verify.SignerMemberAssurance},
	"mut-two-signers-assurance-raised":                {verify.Invalid, verify.LogProofInvalid},
	"mut-two-signers-second-sig-flipped":              {verify.Invalid, verify.SignatureInvalid},

	"mut-activity-added":       {verify.Invalid, verify.SignatureInvalid},
	"mut-checkpoint-flipped":   {verify.Invalid, verify.CheckpointInvalid},
	"mut-checkpoint-redated":   {verify.Invalid, verify.CheckpointInvalid},
	"mut-domain-widened":       {verify.Invalid, verify.SchemaInvalid},
	"mut-duplicate-v":          {verify.Invalid, verify.SchemaInvalid},
	"mut-exclusion-removed":    {verify.Invalid, verify.SignatureInvalid},
	"mut-issue-signers-edited": {verify.Invalid, verify.LogProofInvalid},
	"mut-notes-edited":         {verify.Invalid, verify.SignatureInvalid},
	"mut-org-id-changed":       {verify.Invalid, verify.SignatureInvalid},
	"mut-org-level-raised":     {verify.Invalid, verify.LogProofInvalid},
	"mut-proof-index":          {verify.Invalid, verify.LogProofInvalid},
	"mut-sig-bare-digest":      {verify.Invalid, verify.SignatureInvalid},
	"mut-sig-flipped":          {verify.Invalid, verify.SignatureInvalid},
	"mut-sig-for-revocation":   {verify.Invalid, verify.SignatureInvalid},
	"mut-signature-key-id":     {verify.Invalid, verify.SignatureInvalid},
	"mut-tester-key-flipped":   {verify.Invalid, verify.SchemaInvalid},
	"mut-trailing-newline":     {verify.ValidWithWarnings, verify.RevocationUnchecked},
	"mut-truncated":            {verify.Invalid, verify.SchemaInvalid},
	"mut-unknown-member":       {verify.Invalid, verify.SchemaInvalid},
	"mut-version-2":            {verify.Invalid, verify.SchemaInvalid},
	"mut-window-extended":      {verify.Invalid, verify.SignatureInvalid},
	"mut-window-widened":       {verify.Invalid, verify.SchemaInvalid},

	"mut-urls-checkpoint-flipped":   {verify.Invalid, verify.CheckpointInvalid},
	"mut-urls-checkpoint-redated":   {verify.Invalid, verify.CheckpointInvalid},
	"mut-urls-duplicate-v":          {verify.Invalid, verify.SchemaInvalid},
	"mut-urls-exclusion-removed":    {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-issue-signers-edited": {verify.Invalid, verify.LogProofInvalid},
	"mut-urls-notes-edited":         {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-org-id-changed":       {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-org-level-raised":     {verify.Invalid, verify.LogProofInvalid},
	"mut-urls-proof-index":          {verify.Invalid, verify.LogProofInvalid},
	"mut-urls-sig-flipped":          {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-signature-key-id":     {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-tester-key-flipped":   {verify.Invalid, verify.SchemaInvalid},
	"mut-urls-trailing-newline":     {verify.TargetNotInScope, verify.TargetUnmatched},
	"mut-urls-truncated":            {verify.Invalid, verify.SchemaInvalid},
	"mut-urls-unknown-member":       {verify.Invalid, verify.SchemaInvalid},
	"mut-urls-version-2":            {verify.Invalid, verify.SchemaInvalid},
	"mut-urls-window-extended":      {verify.Invalid, verify.SignatureInvalid},
	"mut-urls-window-widened":       {verify.Invalid, verify.SchemaInvalid},
}

// dishonestAnswers holds the same for the bundles in dishonest/. Their signatures and proofs are genuine, but the
// log says something else than the grant, or in another order.
var dishonestAnswers = map[string]answer{
	"org-of-another-org":            {verify.Invalid, verify.LogBindingInvalid},
	"org-without-domain":            {verify.Invalid, verify.LogBindingInvalid},
	"org-other-evidence":            {verify.Invalid, verify.IdentityEvidenceInvalid},
	"issue-of-another-org":          {verify.Invalid, verify.LogBindingInvalid},
	"issue-of-another-grant":        {verify.Invalid, verify.LogBindingInvalid},
	"issue-at-another-time":         {verify.Invalid, verify.LogBindingInvalid},
	"issue-by-one-signer":           {verify.Invalid, verify.LogBindingInvalid},
	"issue-after-checkpoint":        {verify.Invalid, verify.LogBindingInvalid},
	"key-of-another-org":            {verify.Invalid, verify.LogBindingInvalid},
	"key-before-org":                {verify.Invalid, verify.LogBindingInvalid},
	"key-after-issue":               {verify.Invalid, verify.LogBindingInvalid},
	"key-added-after-issue":         {verify.Invalid, verify.KeyNotYetEnrolled},
	"key-under-two-ids":             {verify.Invalid, verify.LogBindingInvalid},
	"key-revoked-before-issue":      {verify.Invalid, verify.KeyRevokedAtIssuance},
	"key-revoked-at-issue":          {verify.Invalid, verify.KeyRevokedAtIssuance},
	"key-revoked-before-added":      {verify.Invalid, verify.LogBindingInvalid},
	"key-revoked-after-checkpoint":  {verify.Invalid, verify.LogBindingInvalid},
	"key-revocation-of-another-key": {verify.Invalid, verify.LogBindingInvalid},
	"grant-for-another-log":         {verify.Invalid, verify.LogOriginMismatch},
}

// scopeAnswers says for every scope seed whether its query is authorised.
var scopeAnswers = map[string]bool{
	"domain-allowed":          true,
	"domain-excluded":         false,
	"domain-deeper":           false,
	"domain-unicode":          false,
	"domain-public-suffix":    false,
	"path-allowed":            true,
	"path-sibling":            true,
	"path-outside":            false,
	"path-excluded":           false,
	"path-excluded-dots":      false,
	"path-excluded-port":      false,
	"path-excluded-host":      false,
	"path-excluded-fullwidth": false,
	"address-allowed":         true,
	"address-excluded":        false,
	"address-v6":              true,
	"account-allowed":         true,
	"app-excluded":            false,
}

func TestSeedAnswers(t *testing.T) {
	verdict := func(t *testing.T, data []byte, want answer) {
		v := oracle.Verdict(data)
		if v.Status != want.status || !slices.Contains(v.Reasons, want.reason) {
			t.Errorf("got %s %v, want %s with %s", v.Status, v.Reasons, want.status, want.reason)
		}
	}
	checkAnswers(t, "seeds/bundle_decode_verify", seedAnswers, verdict)
	checkAnswers(t, "dishonest", dishonestAnswers, verdict)
	checkAnswers(t, "seeds/scope_match", scopeAnswers, func(t *testing.T, data []byte, want bool) {
		if got, err := oracle.Scope(data); err != nil || got != want {
			t.Errorf("authorised %v (%v), want %v", got, err, want)
		}
	})
}

// checkAnswers runs check for every file of a folder, and wants an answer for each file and a file for each answer.
func checkAnswers[A any](t *testing.T, folder string, answers map[string]A, check func(*testing.T, []byte, A)) {
	files, err := os.ReadDir(filepath.Join("..", folder))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(answers) {
		t.Errorf("%s: %d files, but %d expected answers", folder, len(files), len(answers))
	}
	for _, file := range files {
		t.Run(folder+"/"+file.Name(), func(t *testing.T) {
			want, ok := answers[file.Name()]
			if !ok {
				t.Fatal("no expected answer for this file: add it to the table in this file")
			}
			data, err := os.ReadFile(filepath.Join("..", folder, file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			check(t, data, want)
		})
	}
}

// unreadablePDFs are the PDF seeds that the extractor has to refuse.
var unreadablePDFs = []string{"edge-empty-xref", "edge-header-only", "edge-startxref-only",
	"golden-junk-prefix", "golden-tail", "golden-truncated"}

// The PDF targets take a refusal for an answer, so their replay alone would not show that the extractor no longer
// reads a genuine carrier, and the fuzzer would then start from seeds that lead nowhere.
func TestCarriersAreRead(t *testing.T) {
	// The bundle that a carrier has to give back, by the name of its seed in bundle_decode_verify.
	carried := map[string]string{
		"golden-no-url": "golden", "edge-objstm-xrefstm": "golden", "edge-incremental-update": "golden",
	}
	for _, name := range []string{"golden", "member-revoked-after", "two-signers", "domain-control", "urls-hours", "cloud-app", "passkey"} {
		carried[name] = name
	}
	for _, target := range []string{"pdfcarrier_extract", "extract"} {
		for pdf, name := range carried {
			t.Run(target+"/"+pdf, func(t *testing.T) {
				want, err := os.ReadFile(filepath.Join("..", "seeds", "bundle_decode_verify", name))
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join("..", "seeds", target, pdf))
				if err != nil {
					t.Fatal(err)
				}
				if got, err := pdfcarrier.Extract(t.Context(), data); err != nil || !bytes.Equal(got, want) {
					t.Errorf("the bundle does not come back: %v", err)
				}
			})
		}
		// Every other seed carries a tampered bundle, or is damaged on purpose.
		files, err := os.ReadDir(filepath.Join("..", "seeds", target))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if carried[file.Name()] != "" {
				continue
			}
			t.Run(target+"/"+file.Name(), func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join("..", "seeds", target, file.Name()))
				if err != nil {
					t.Fatal(err)
				}
				_, err = pdfcarrier.Extract(t.Context(), data)
				if refused := err != nil; refused != slices.Contains(unreadablePDFs, file.Name()) {
					t.Errorf("refused: %v (%v)", refused, err)
				}
			})
		}
	}
}

// Regressions: every file under fuzz/regressions/<target>/ must pass (empty until a finding is fixed).
func TestRegressions(t *testing.T) {
	for target, run := range targets {
		files, _ := filepath.Glob(filepath.Join("..", "regressions", target, "*"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(target+"/"+filepath.Base(file), func(t *testing.T) { run(data) })
		}
	}
}

func BenchmarkSeeds(b *testing.B) {
	for target, run := range targets {
		files, _ := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(target+"/"+filepath.Base(file), func(b *testing.B) {
				for range b.N {
					run(data)
				}
			})
		}
	}
}

func FuzzBundleDecodeVerify(f *testing.F) { fuzz(f, "bundle_decode_verify", BundleDecodeVerify) }
func FuzzScopeMatch(f *testing.F)         { fuzz(f, "scope_match", ScopeMatch) }
func FuzzPDFCarrierExtract(f *testing.F)  { fuzz(f, "pdfcarrier_extract", PDFCarrierExtract) }
func FuzzExtract(f *testing.F)            { fuzz(f, "extract", Extract) }

func fuzz(f *testing.F, target string, run func([]byte)) {
	files, _ := filepath.Glob(filepath.Join("..", "seeds", target, "*"))
	for _, file := range files {
		if data, err := os.ReadFile(file); err == nil {
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) { run(data) })
}
