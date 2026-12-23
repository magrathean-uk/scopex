package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

// IdentityBasis says what, beyond the operator's own log, supports the link
// between the signing keys and the organisation.
type IdentityBasis string

const (
	// IdentityDNSVerified: every signing key is listed in a live
	// _scopex.<org domain> TXT record of a logged domain that covers the
	// matched target.
	IdentityDNSVerified IdentityBasis = "dns-verified"
	// IdentityEvidenceVerified: the caller's IdentityVerifier accepted the
	// organisation's committed identity evidence.
	IdentityEvidenceVerified IdentityBasis = "evidence-verified"
	// IdentityOperatorAttested: only the log operator vouches for the keys.
	IdentityOperatorAttested IdentityBasis = "operator-attested"
)

const (
	// DNSKeyRecordPrefix starts a TXT record value naming an authorised key.
	DNSKeyRecordPrefix = "scopex-key="
	// DefaultDNSTimeout bounds the whole DNS identity check of one verification.
	DefaultDNSTimeout = 3 * time.Second
	maxTXTRecords     = 64
	maxDNSLookups     = 32 // at the same time
)

// TXTResolver is the subset of *net.Resolver the DNS identity check needs.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// KeyIdentityResult is what an independent source says about signing keys.
type KeyIdentityResult struct {
	// Accepted holds the fingerprints that the organisation lists.
	Accepted map[canon.Digest]bool
	// Published: at least one well-formed key record exists under the domains
	// asked, so a key that is not accepted contradicts the organisation.
	Published bool
	// Failed: at least one lookup failed or timed out, so a key that is not
	// accepted is not proved to be missing.
	Failed bool
}

// KeyIdentityVerifier checks, independently of the log operator, that key
// fingerprints are authorised by the organisation.
type KeyIdentityVerifier interface {
	VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) KeyIdentityResult
}

// Memoise keeps the first answer for each input, a failed one included. It is
// for the few verifications of one request: a result never expires.
func Memoise(v KeyIdentityVerifier) KeyIdentityVerifier {
	if v == nil {
		return nil // Policy.KeyIdentity must stay nil: no check is configured.
	}
	return &memoisedIdentity{source: v, answers: make(map[string]KeyIdentityResult)}
}

type memoisedIdentity struct {
	source  KeyIdentityVerifier
	mu      sync.Mutex
	answers map[string]KeyIdentityResult
}

func (m *memoisedIdentity) VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) KeyIdentityResult {
	input, err := canon.Marshal(struct {
		Org          tlog.Entry     `json:"org"`
		Fingerprints []canon.Digest `json:"fingerprints"`
	}{org, fingerprints})
	if err != nil {
		return m.source.VerifyKeys(ctx, org, fingerprints)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if known, ok := m.answers[string(input)]; ok {
		return known
	}
	result := m.source.VerifyKeys(ctx, org, fingerprints)
	m.answers[string(input)] = result
	return result
}

// DNSIdentity accepts a key when one of the domains in the entry it is given
// publishes TXT "scopex-key=<base64 fingerprint>" at _scopex.<domain>.
// Verify passes only the logged domains that cover the matched target.
// Several records are allowed. A bare base64 fingerprint, the format used at
// enrolment, is accepted too.
type DNSIdentity struct {
	Resolver TXTResolver
	Timeout  time.Duration
}

func (d DNSIdentity) VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) KeyIdentityResult {
	result := KeyIdentityResult{Accepted: make(map[canon.Digest]bool, len(fingerprints))}
	if len(fingerprints) == 0 {
		return result
	}
	if d.Resolver == nil {
		result.Failed = true
		return result
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = DefaultDNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// All domains share the time limit, so one slow name server must not keep
	// the others from being asked.
	type answer struct {
		records []string
		err     error
	}
	domains := make(chan string, len(org.Domains))
	for _, domain := range org.Domains {
		domains <- domain
	}
	close(domains)
	answers := make(chan answer, len(org.Domains))
	for range min(len(org.Domains), maxDNSLookups) {
		go func() {
			for domain := range domains {
				records, err := d.Resolver.LookupTXT(ctx, "_scopex."+strings.TrimSuffix(domain, ".")+".")
				answers <- answer{records, err}
			}
		}()
	}
	listed := make(map[canon.Digest]bool)
	for range org.Domains {
		var got answer
		select {
		case got = <-answers:
		case <-ctx.Done():
			got.err = ctx.Err() // Do not wait for a resolver that ignores the limit.
		}
		if got.err != nil {
			result.Failed = result.Failed || !noSuchRecord(got.err)
			continue
		}
		for _, record := range got.records[:min(len(got.records), maxTXTRecords)] {
			if fingerprint, ok := keyRecord(record); ok {
				listed[fingerprint] = true
			}
		}
	}
	result.Published = len(listed) != 0
	for _, fingerprint := range fingerprints {
		if listed[fingerprint] {
			result.Accepted[fingerprint] = true
		}
	}
	return result
}

// noSuchRecord tells an answer that no record exists from a lookup that failed.
func noSuchRecord(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// keyRecord reads the fingerprint in a TXT record value.
func keyRecord(record string) (canon.Digest, bool) {
	value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(record), DNSKeyRecordPrefix))
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != len(canon.Digest{}) || base64.StdEncoding.EncodeToString(raw) != value {
		return canon.Digest{}, false
	}
	return canon.Digest(raw), true
}
