package verify

import (
	"context"
	"encoding/base64"
	"strings"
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
)

// TXTResolver is the subset of *net.Resolver the DNS identity check needs.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// KeyIdentityVerifier checks, independently of the log operator, that a key
// fingerprint is authorised by the organisation. It returns the fingerprints
// it accepted.
type KeyIdentityVerifier interface {
	VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) map[canon.Digest]bool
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

func (d DNSIdentity) VerifyKeys(ctx context.Context, org tlog.Entry, fingerprints []canon.Digest) map[canon.Digest]bool {
	accepted := make(map[canon.Digest]bool, len(fingerprints))
	if d.Resolver == nil || len(fingerprints) == 0 {
		return accepted
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = DefaultDNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	listed := make(map[string]bool)
	for _, domain := range org.Domains {
		if ctx.Err() != nil {
			break
		}
		records, err := d.Resolver.LookupTXT(ctx, "_scopex."+strings.TrimSuffix(domain, ".")+".")
		if err != nil {
			continue
		}
		for i, record := range records {
			if i >= maxTXTRecords {
				break
			}
			value := strings.TrimSpace(record)
			value = strings.TrimPrefix(value, DNSKeyRecordPrefix)
			listed[strings.TrimSpace(value)] = true
		}
	}
	for _, fp := range fingerprints {
		if listed[base64.StdEncoding.EncodeToString(fp[:])] {
			accepted[fp] = true
		}
	}
	return accepted
}
