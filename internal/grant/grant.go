// Package grant defines version 1 authorisation grants and their signed encoding.
package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/canon"
)

const (
	Version    = 1
	MaxTargets = 500
	MaxWindow  = 90 * 24 * time.Hour
	MaxNotes   = 500
)

type Activity string

const (
	Recon             Activity = "recon"
	VulnScan          Activity = "vuln-scan"
	Exploit           Activity = "exploit"
	SocialEngineering Activity = "social-engineering"
	Physical          Activity = "physical"
	DoS               Activity = "dos"
	CredentialAttacks Activity = "credential-attacks"
	PostExploitation  Activity = "post-exploitation"
)

type ConstraintFlag string

const (
	NoDoS             ConstraintFlag = "no-dos"
	NoDataExfil       ConstraintFlag = "no-data-exfil"
	BusinessHoursOnly ConstraintFlag = "business-hours-only"
)

// BusinessHours is a daily local-time window, inclusive at Start and exclusive at End.
type BusinessHours struct {
	Timezone string `json:"timezone"`
	Start    string `json:"start"`
	End      string `json:"end"`
}

type Constraints struct {
	Flags         []ConstraintFlag `json:"flags"`
	BusinessHours *BusinessHours   `json:"business_hours,omitempty"`
}

type Tester struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
}

// Grant is the private, signed payload. Dates are encoded as UTC RFC 3339.
type Grant struct {
	V           int         `json:"v"`
	GrantID     string      `json:"grant_id"`
	OrgID       string      `json:"org_id"`
	OrgDomains  []string    `json:"org_domains"`
	Tester      Tester      `json:"tester"`
	Targets     []Target    `json:"targets"`
	Exclusions  []Exclusion `json:"exclusions"`
	NotBefore   time.Time   `json:"not_before"`
	NotAfter    time.Time   `json:"not_after"`
	Activities  []Activity  `json:"activities"`
	Constraints Constraints `json:"constraints"`
	Contact     string      `json:"contact"`
	Notes       string      `json:"notes"`
	Salt        []byte      `json:"salt"`
	IssuedAt    time.Time   `json:"issued_at"`
}

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidID checks the shared syntax for organisation and key identifiers.
func ValidID(id string) bool { return identifier.MatchString(id) }

// ValidInstant checks that an instant is representable in the Scopex UTC wire form.
func ValidInstant(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Year() >= 1 && t.Year() <= 9999
}

// ValidText checks the Unicode scalar limit and rejects control characters.
// Notes may contain tabs and newlines.
func ValidText(value string, max int, multiline bool) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > max {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t' || r == '\r')) {
			return false
		}
	}
	return true
}

// New constructs a normalised grant with a fresh ID and salt. It replaces
// any draft ID and salt, and fills a missing issue time from now.
func New(draft Grant, now time.Time) (Grant, error) {
	if draft.V != 0 && draft.V != Version {
		return Grant{}, errors.New("unsupported grant draft version")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Grant{}, err
	}
	draft.GrantID = idEncoding.EncodeToString(id[:])
	draft.Salt = make([]byte, 32)
	if _, err := rand.Read(draft.Salt); err != nil {
		return Grant{}, err
	}
	draft.V = Version
	if draft.IssuedAt.IsZero() {
		draft.IssuedAt = now
	}
	return draft.normalise()
}

// DecodeDraft reads editable JSON strictly. Use New to assign its ID and salt.
func DecodeDraft(data []byte) (Grant, error) {
	var g Grant
	err := canon.Decode(data, &g)
	return g, err
}

// Decode accepts only a complete, normalised canonical grant.
func Decode(data []byte) (Grant, error) {
	g, err := DecodeDraft(data)
	if err != nil {
		return Grant{}, err
	}
	encoded, err := g.Canonical()
	if err != nil {
		return Grant{}, err
	}
	if !bytes.Equal(data, encoded) {
		return Grant{}, errors.New("grant is not in canonical form")
	}
	return g, nil
}

// Canonical validates and encodes a grant for signing.
func (g Grant) Canonical() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return canon.Marshal(g)
}

// Digest computes SHA-256 over the canonical grant.
func (g Grant) Digest() (canon.Digest, error) {
	data, err := g.Canonical()
	if err != nil {
		return canon.Digest{}, err
	}
	return canon.Sum(data), nil
}

// Validate checks limits, semantics, and the normalised spelling of signed fields.
func (g Grant) Validate() error {
	n, err := g.normalise()
	if err != nil {
		return err
	}
	if !slices.Equal(n.OrgDomains, g.OrgDomains) ||
		!slices.Equal(n.Targets, g.Targets) || !slices.Equal(n.Exclusions, g.Exclusions) ||
		!ValidInstant(g.IssuedAt) || !ValidInstant(g.NotBefore) || !ValidInstant(g.NotAfter) {
		return errors.New("grant fields are not normalised")
	}
	return nil
}

func (g Grant) normalise() (Grant, error) {
	if g.V != Version || !ValidID(g.OrgID) {
		return Grant{}, errors.New("invalid grant version or organisation identifier")
	}
	id, err := idEncoding.DecodeString(g.GrantID)
	if err != nil || len(id) != 16 || idEncoding.EncodeToString(id) != g.GrantID || len(g.Salt) != 32 {
		return Grant{}, errors.New("invalid grant ID or salt")
	}
	if strings.TrimSpace(g.Tester.Name) == "" || !ValidText(g.Tester.Name, 200, false) ||
		len(g.Tester.PublicKey) != ed25519.PublicKeySize ||
		strings.TrimSpace(g.Contact) == "" || !ValidText(g.Contact, 320, false) ||
		!ValidText(g.Notes, MaxNotes, true) {
		return Grant{}, errors.New("invalid tester, contact or notes")
	}
	g.IssuedAt, g.NotBefore, g.NotAfter = g.IssuedAt.UTC(), g.NotBefore.UTC(), g.NotAfter.UTC()
	if !ValidInstant(g.IssuedAt) || !ValidInstant(g.NotBefore) || !ValidInstant(g.NotAfter) ||
		!g.NotBefore.Before(g.NotAfter) || g.NotAfter.Sub(g.NotBefore) > MaxWindow ||
		!g.IssuedAt.Before(g.NotAfter) {
		return Grant{}, errors.New("invalid grant time window")
	}
	if len(g.Targets) == 0 || len(g.Targets) > MaxTargets || len(g.Exclusions) > MaxTargets {
		return Grant{}, errors.New("invalid number of targets or exclusions")
	}
	g.OrgDomains, err = NormalizeDomains(g.OrgDomains)
	if err != nil {
		return Grant{}, err
	}
	g.Targets = slices.Clone(g.Targets)
	for i, t := range g.Targets {
		selector, err := t.Selector.Normalize()
		if err != nil {
			return Grant{}, fmt.Errorf("target %d: %w", i, err)
		}
		if err := selector.validateTargetBreadth(); err != nil {
			return Grant{}, fmt.Errorf("target %d: %w", i, err)
		}
		g.Targets[i].Selector = selector
		basis := selector.Basis(g.OrgDomains)
		if t.Basis == "" {
			g.Targets[i].Basis = basis
		} else if t.Basis != Asserted && (t.Basis != OrgDomain || basis != OrgDomain) {
			return Grant{}, errors.New("invalid target basis")
		}
	}
	g.Exclusions = slices.Clone(g.Exclusions)
	for i, exclusion := range g.Exclusions {
		g.Exclusions[i], err = exclusion.Normalize()
		if err != nil {
			return Grant{}, fmt.Errorf("exclusion %d: %w", i, err)
		}
	}
	if len(g.Activities) == 0 || len(g.Activities) > 8 {
		return Grant{}, errors.New("invalid number of activities")
	}
	seen := make(map[Activity]bool)
	for _, activity := range g.Activities {
		switch activity {
		case Recon, VulnScan, Exploit, SocialEngineering, Physical, DoS, CredentialAttacks, PostExploitation:
		default:
			return Grant{}, errors.New("unknown activity")
		}
		if seen[activity] {
			return Grant{}, errors.New("duplicate activity")
		}
		seen[activity] = true
	}
	if err := g.Constraints.validate(); err != nil {
		return Grant{}, err
	}
	return g, nil
}

func (c Constraints) validate() error {
	if len(c.Flags) > 3 {
		return errors.New("too many constraints")
	}
	seen := make(map[ConstraintFlag]bool)
	for _, flag := range c.Flags {
		switch flag {
		case NoDoS, NoDataExfil, BusinessHoursOnly:
		default:
			return errors.New("unknown constraint")
		}
		if seen[flag] {
			return errors.New("duplicate constraint")
		}
		seen[flag] = true
	}
	hours := c.BusinessHours
	if seen[BusinessHoursOnly] != (hours != nil) {
		return errors.New("business-hours-only requires a timezone and window")
	}
	if hours == nil {
		return nil
	}
	if hours.Timezone == "" || hours.Timezone == "Local" || len(hours.Timezone) > 100 {
		return errors.New("invalid timezone")
	}
	if _, err := time.LoadLocation(hours.Timezone); err != nil {
		return errors.New("invalid timezone")
	}
	start, e1 := time.Parse("15:04", hours.Start)
	end, e2 := time.Parse("15:04", hours.End)
	if e1 != nil || e2 != nil || start.Format("15:04") != hours.Start ||
		end.Format("15:04") != hours.End || !start.Before(end) {
		return errors.New("invalid business-hours window")
	}
	return nil
}

// AllowsTime applies the daily business-hours constraint, if present.
func (c Constraints) AllowsTime(at time.Time) bool {
	if c.BusinessHours == nil {
		return true
	}
	loc, err := time.LoadLocation(c.BusinessHours.Timezone)
	if err != nil {
		return false
	}
	local := at.In(loc).Format("15:04")
	return c.BusinessHours.Start <= local && local < c.BusinessHours.End
}

// DomainsVerifiedBy reports whether every domain claimed by the grant occurs
// in the authenticated organisation registration.
func (g Grant) DomainsVerifiedBy(registered []string) bool {
	if len(g.OrgDomains) == 0 {
		return false
	}
	for _, domain := range g.OrgDomains {
		if !slices.Contains(registered, domain) {
			return false
		}
	}
	return true
}
