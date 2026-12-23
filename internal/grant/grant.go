// Package grant defines authorisation grants and their signed encoding.
package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/magrathean-uk/scopex/internal/canon"
)

const (
	// Version is what New makes. LegacyVersion names no log, and its signatures
	// cover a bare digest. It stays readable for grants already handed out, but
	// is never signed or issued again.
	Version       = 2
	LegacyVersion = 1

	MaxTargets = 500
	MaxWindow  = 90 * 24 * time.Hour
	// MaxLead limits the start of a new grant after its time of issue, so that a
	// signature does not become usable long after everyone has forgotten it.
	MaxLead  = 90 * 24 * time.Hour
	MaxNotes = 500
)

type ConstraintFlag string

const (
	NoDoS             ConstraintFlag = "no-dos"
	NoDataExfil       ConstraintFlag = "no-data-exfil"
	BusinessHoursOnly ConstraintFlag = "business-hours-only"
)

var constraintFlags = []ConstraintFlag{NoDoS, NoDataExfil, BusinessHoursOnly}

// ConstraintFlags returns every constraint in the documented order.
func ConstraintFlags() []ConstraintFlag { return slices.Clone(constraintFlags) }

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
// LogOrigin names the one log that may issue the grant. Version 1 has none.
type Grant struct {
	V           int         `json:"v"`
	LogOrigin   string      `json:"log_origin,omitempty"`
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
var zoneName = regexp.MustCompile(`^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*$`)

// ValidID checks the shared syntax for organisation and key identifiers.
func ValidID(id string) bool { return identifier.MatchString(id) }

// ValidInstant checks that an instant is representable in the Scopex UTC wire form.
func ValidInstant(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Year() >= 1 && t.Year() <= 9999
}

// ValidOrigin checks the name of a transparency log, which is also the key name
// of its signed checkpoints.
func ValidOrigin(origin string) bool {
	return origin != "" && len(origin) <= 253 && ValidText(origin, 253, false) &&
		!strings.ContainsRune(origin, '+') && strings.IndexFunc(origin, unicode.IsSpace) < 0
}

// ValidText checks the Unicode scalar limit and rejects control characters.
// Notes may contain tabs and newlines.
func ValidText(value string, max int, multiline bool) bool {
	return checkText(value, max, multiline) == nil
}

func checkText(value string, max int, multiline bool) error {
	if !utf8.ValidString(value) {
		return reasonInvalidText
	}
	if utf8.RuneCountInString(value) > max {
		return reasonTooLong
	}
	for _, r := range value {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t' || r == '\r')) {
			return reasonControlCharacters
		}
	}
	return nil
}

func checkRequiredText(value string, max int) error {
	if strings.TrimSpace(value) == "" {
		return reasonRequired
	}
	return checkText(value, max, false)
}

// Disguised reports a character that shows nothing or changes the order of the
// text around it. Such a character can make a grant read differently from the
// bytes that are signed.
func Disguised(r rune) bool {
	const brailleBlank = '\u2800'
	return r == brailleBlank || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp,
		unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// New constructs a normalised grant with a fresh ID and salt. It replaces
// any draft ID and salt, and fills a missing issue time from now. The draft
// names the log that will issue the grant.
func New(draft Grant, now time.Time) (Grant, error) {
	if draft.V != 0 && draft.V != Version {
		return Grant{}, fieldError("v", -1, reasonUnsupportedVersion)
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
	g, err := draft.normalise()
	if err != nil {
		return Grant{}, err
	}
	if err := g.CheckIssuable(); err != nil {
		return Grant{}, err
	}
	return g, nil
}

// DecodeDraft reads editable JSON strictly. Use New to assign its ID and salt.
func DecodeDraft(data []byte) (Grant, error) {
	var g Grant
	err := canon.DecodeWithLimit(data, &g, canon.MaxShortArray)
	return g, err
}

// Decode accepts only a complete, normalised canonical grant of a readable
// version. It does not apply CheckIssuable, so that a grant once issued can
// always be read and revoked.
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
// The answer for given bytes is the same in every build.
func (g Grant) Validate() error {
	n, err := g.normalise()
	if err != nil {
		return err
	}
	for _, list := range []struct {
		field string
		index int
	}{
		{"org_domains", firstDifference(n.OrgDomains, g.OrgDomains)},
		{"targets", firstDifference(n.Targets, g.Targets)},
		{"exclusions", firstDifference(n.Exclusions, g.Exclusions)},
	} {
		if list.index >= 0 {
			return fieldError(list.field, list.index, reasonNotNormalised)
		}
	}
	for _, instant := range g.instants() {
		if !ValidInstant(instant.at) {
			return fieldError(instant.field, -1, reasonNotNormalised)
		}
	}
	return nil
}

// firstDifference compares lists of equal length and returns -1 if they agree.
func firstDifference[T comparable](a, b []T) int {
	for i := range a {
		if a[i] != b[i] {
			return i
		}
	}
	return -1
}

type namedInstant struct {
	field string
	at    time.Time
}

func (g Grant) instants() []namedInstant {
	return []namedInstant{{"issued_at", g.IssuedAt}, {"not_before", g.NotBefore}, {"not_after", g.NotAfter}}
}

// CheckIssuable applies the rules for a new grant that can change with this
// build or with policy: the public suffix list, the time zone names, the
// permitted characters and the start. Decode and Validate leave them out,
// because a grant already signed must stay readable. The grant must be valid.
func (g Grant) CheckIssuable() error {
	if g.V != Version {
		return fieldError("v", -1, reasonUnsupportedVersion)
	}
	for _, text := range []struct{ field, value string }{
		{"log_origin", g.LogOrigin}, {"tester.name", g.Tester.Name}, {"contact", g.Contact}, {"notes", g.Notes},
	} {
		if strings.ContainsFunc(text.value, Disguised) {
			return fieldError(text.field, -1, reasonDisguisedText)
		}
	}
	if g.NotBefore.Sub(g.IssuedAt) > MaxLead {
		return fieldError("not_before", -1, reasonStartsTooLate)
	}
	for i, target := range g.Targets {
		if strings.ContainsFunc(target.PathPrefix, Disguised) {
			return fieldError("targets", i, reasonDisguisedText)
		}
		if target.widerThanRegistrable() {
			return fieldError("targets", i, reasonDomainTooWide)
		}
		if target.Basis != target.Selector.Basis(g.OrgDomains) {
			return fieldError("targets", i, reasonInvalidBasis)
		}
	}
	for i, exclusion := range g.Exclusions {
		if strings.ContainsFunc(exclusion.PathPrefix, Disguised) {
			return fieldError("exclusions", i, reasonDisguisedText)
		}
	}
	if hours := g.Constraints.BusinessHours; hours != nil {
		if _, known := Location(hours.Timezone); !known {
			return fieldError("constraints.business_hours.timezone", -1, reasonUnknownTimezone)
		}
	}
	return nil
}

func (g Grant) normalise() (Grant, error) {
	switch g.V {
	case Version:
		if g.LogOrigin == "" {
			return Grant{}, fieldError("log_origin", -1, reasonRequired)
		}
		if !ValidOrigin(g.LogOrigin) {
			return Grant{}, fieldError("log_origin", -1, reasonInvalidOrigin)
		}
	case LegacyVersion:
		if g.LogOrigin != "" {
			return Grant{}, fieldError("log_origin", -1, reasonNotAllowed)
		}
	default:
		return Grant{}, fieldError("v", -1, reasonUnsupportedVersion)
	}
	if !ValidID(g.OrgID) {
		return Grant{}, fieldError("org_id", -1, reasonInvalidID)
	}
	id, err := idEncoding.DecodeString(g.GrantID)
	if err != nil || len(id) != 16 || idEncoding.EncodeToString(id) != g.GrantID {
		return Grant{}, fieldError("grant_id", -1, reasonInvalidID)
	}
	if len(g.Salt) != 32 {
		return Grant{}, fieldError("salt", -1, reasonInvalidLength)
	}
	if err := checkRequiredText(g.Tester.Name, 200); err != nil {
		return Grant{}, fieldError("tester.name", -1, err)
	}
	if len(g.Tester.PublicKey) != ed25519.PublicKeySize {
		return Grant{}, fieldError("tester.public_key", -1, reasonInvalidLength)
	}
	if err := checkRequiredText(g.Contact, 320); err != nil {
		return Grant{}, fieldError("contact", -1, err)
	}
	if err := checkText(g.Notes, MaxNotes, true); err != nil {
		return Grant{}, fieldError("notes", -1, err)
	}
	g.IssuedAt, g.NotBefore, g.NotAfter = g.IssuedAt.UTC(), g.NotBefore.UTC(), g.NotAfter.UTC()
	for _, instant := range g.instants() {
		if instant.at.IsZero() {
			return Grant{}, fieldError(instant.field, -1, reasonRequired)
		}
		if !ValidInstant(instant.at) {
			return Grant{}, fieldError(instant.field, -1, reasonInvalidTime)
		}
	}
	if !g.NotBefore.Before(g.NotAfter) {
		return Grant{}, fieldError("not_after", -1, reasonInvalidWindow)
	}
	if g.NotAfter.Sub(g.NotBefore) > MaxWindow {
		return Grant{}, fieldError("not_after", -1, reasonWindowTooLong)
	}
	if !g.IssuedAt.Before(g.NotAfter) {
		return Grant{}, fieldError("not_after", -1, reasonEndsBeforeIssue)
	}
	if len(g.Targets) == 0 {
		return Grant{}, fieldError("targets", -1, reasonRequired)
	}
	if len(g.Targets) > MaxTargets {
		return Grant{}, fieldError("targets", -1, reasonTooMany)
	}
	if len(g.Exclusions) > MaxTargets {
		return Grant{}, fieldError("exclusions", -1, reasonTooMany)
	}
	domains, i, err := normalizeDomains(g.OrgDomains)
	if err != nil {
		return Grant{}, fieldError("org_domains", i, err)
	}
	g.OrgDomains = domains
	g.Targets = slices.Clone(g.Targets)
	for i, t := range g.Targets {
		selector, err := t.Selector.Normalize()
		if err != nil {
			return Grant{}, fieldError("targets", i, err)
		}
		if selector.cidrTooWide() {
			return Grant{}, fieldError("targets", i, reasonCIDRTooWide)
		}
		g.Targets[i].Selector = selector
		switch {
		case t.Basis == "":
			// Only a draft lacks the basis. Validate refuses it whatever this gives.
			g.Targets[i].Basis = selector.Basis(g.OrgDomains)
		case t.Basis == Asserted:
		case t.Basis == OrgDomain && slices.ContainsFunc(g.OrgDomains, selector.liesUnder):
		default:
			return Grant{}, fieldError("targets", i, reasonInvalidBasis)
		}
	}
	g.Exclusions = slices.Clone(g.Exclusions)
	for i, exclusion := range g.Exclusions {
		g.Exclusions[i], err = exclusion.Normalize()
		if err != nil {
			return Grant{}, fieldError("exclusions", i, err)
		}
	}
	if len(g.Activities) == 0 {
		return Grant{}, fieldError("activities", -1, reasonRequired)
	}
	if len(g.Activities) > len(activities) {
		return Grant{}, fieldError("activities", -1, reasonTooMany)
	}
	for i, activity := range g.Activities {
		if !activity.Known() {
			return Grant{}, fieldError("activities", i, reasonUnknownActivity)
		}
		if slices.Contains(g.Activities[:i], activity) {
			return Grant{}, fieldError("activities", i, reasonDuplicate)
		}
	}
	if err := g.Constraints.validate(); err != nil {
		return Grant{}, err
	}
	return g, nil
}

func (c Constraints) validate() error {
	const flags, window = "constraints.flags", "constraints.business_hours"
	if len(c.Flags) > len(constraintFlags) {
		return fieldError(flags, -1, reasonTooMany)
	}
	for i, flag := range c.Flags {
		if !slices.Contains(constraintFlags, flag) {
			return fieldError(flags, i, reasonUnknownConstraint)
		}
		if slices.Contains(c.Flags[:i], flag) {
			return fieldError(flags, i, reasonDuplicate)
		}
	}
	hours := c.BusinessHours
	if !slices.Contains(c.Flags, BusinessHoursOnly) {
		if hours != nil {
			return fieldError(window, -1, reasonFlagMissing)
		}
		return nil
	}
	if hours == nil {
		return fieldError(window, -1, reasonRequired)
	}
	// Whether the zone exists depends on the build, so only its form counts here.
	if hours.Timezone == "Local" || len(hours.Timezone) > 100 || !zoneName.MatchString(hours.Timezone) {
		return fieldError(window+".timezone", -1, reasonInvalidTimezone)
	}
	start, err := time.Parse("15:04", hours.Start)
	if err != nil || start.Format("15:04") != hours.Start {
		return fieldError(window+".start", -1, reasonInvalidTime)
	}
	end, err := time.Parse("15:04", hours.End)
	if err != nil || end.Format("15:04") != hours.End {
		return fieldError(window+".end", -1, reasonInvalidTime)
	}
	if !start.Before(end) {
		return fieldError(window+".end", -1, reasonInvalidWindow)
	}
	return nil
}

// AllowsTime applies the daily business-hours constraint, if present. It is not
// known when this build does not have the grant's time zone.
func (c Constraints) AllowsTime(at time.Time) (allowed, known bool) {
	if c.BusinessHours == nil {
		return true, true
	}
	loc, known := Location(c.BusinessHours.Timezone)
	if !known {
		return false, false
	}
	local := at.In(loc).Format("15:04")
	return c.BusinessHours.Start <= local && local < c.BusinessHours.End, true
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
