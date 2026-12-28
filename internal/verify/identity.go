package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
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
	maxParentLookups  = 64 // beside the domains of the entry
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
	// asked or their parents, so a key that is not accepted contradicts the
	// organisation. Records of the parents do not count if they list every key.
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
// The operator chooses which domains it logs, so the parents of each domain up
// to the registrable one are asked too. Their records can contradict a key but
// never accept it.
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
	type question struct {
		domain string
		parent bool
	}
	type answer struct {
		question
		records []string
		err     error
	}
	parents, all := parentDomains(org.Domains)
	result.Failed = !all
	questions := make(chan question, len(org.Domains)+len(parents))
	for _, domain := range org.Domains {
		questions <- question{domain, false}
	}
	for _, domain := range parents {
		questions <- question{domain, true}
	}
	close(questions)
	count := len(questions)
	answers := make(chan answer, count)
	for range min(count, maxDNSLookups) {
		go func() {
			for q := range questions {
				if ctx.Err() != nil {
					return // The loop below counts what was not asked as failed.
				}
				records, err := d.Resolver.LookupTXT(ctx, "_scopex."+strings.TrimSuffix(q.domain, ".")+".")
				answers <- answer{q, records, err}
			}
		}()
	}
	listed, listedAbove := make(map[canon.Digest]bool), make(map[canon.Digest]bool)
	for range count {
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
			if fingerprint, ok := keyRecord(record); ok && got.parent {
				listedAbove[fingerprint] = true
			} else if ok {
				listed[fingerprint] = true
			}
		}
	}
	result.Published = len(listed) != 0 || (len(listedAbove) != 0 &&
		slices.ContainsFunc(fingerprints, func(f canon.Digest) bool { return !listed[f] && !listedAbove[f] }))
	for _, fingerprint := range fingerprints {
		if listed[fingerprint] {
			result.Accepted[fingerprint] = true
		}
	}
	return result
}

// parentDomains returns the parents that are not among the domains themselves,
// and whether these are all of them. The registrable domains come first, because
// an organisation usually publishes its keys there.
func parentDomains(domains []string) (parents []string, all bool) {
	known := make(map[string]bool, len(domains))
	for _, domain := range domains {
		known[domain] = true
	}
	var between []string
	for _, domain := range domains {
		for i, parent := range grant.ParentDomains(domain) {
			switch {
			case known[parent]:
				continue
			case i == 0:
				parents = append(parents, parent)
			default:
				between = append(between, parent)
			}
			known[parent] = true
		}
	}
	parents = append(parents, between...)
	return parents[:min(len(parents), maxParentLookups)], len(parents) <= maxParentLookups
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
