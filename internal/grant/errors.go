package grant

import (
	"errors"
	"fmt"
)

// FieldError names the one field of a grant that is wrong. Reason is a stable
// word for programs, and Error adds what to do. Neither holds the submitted
// value, so both may be shown and logged.
type FieldError struct {
	Field  string // the path in the JSON form, for example "tester.name"
	Index  int    // position in a list, counted from 0, or -1
	Reason string
}

func (e *FieldError) Error() string {
	field := e.Field
	if e.Index >= 0 {
		field = fmt.Sprintf("%s[%d]", e.Field, e.Index)
	}
	return field + ": " + reason(e.Reason).text()
}

// reason is the cause without the field, for a single name or selector.
type reason string

const (
	reasonRequired           reason = "required"
	reasonNotAllowed         reason = "not_allowed"
	reasonTooLong            reason = "too_long"
	reasonTooMany            reason = "too_many"
	reasonDuplicate          reason = "duplicate"
	reasonNotNormalised      reason = "not_normalised"
	reasonControlCharacters  reason = "control_characters"
	reasonDisguisedText      reason = "disguised_text"
	reasonInvalidText        reason = "invalid_text"
	reasonUnsupportedVersion reason = "unsupported_version"
	reasonInvalidOrigin      reason = "invalid_origin"
	reasonInvalidID          reason = "invalid_identifier"
	reasonInvalidLength      reason = "invalid_length"
	reasonInvalidTime        reason = "invalid_time"
	reasonInvalidWindow      reason = "invalid_window"
	reasonWindowTooLong      reason = "window_too_long"
	reasonEndsBeforeIssue    reason = "ends_before_issue"
	reasonStartsTooLate      reason = "starts_too_late"
	reasonInvalidDomain      reason = "invalid_domain"
	reasonDomainTooWide      reason = "domain_too_wide"
	reasonInvalidScheme      reason = "invalid_scheme"
	reasonInvalidPath        reason = "invalid_path"
	reasonInvalidCIDR        reason = "invalid_cidr"
	reasonCIDRTooWide        reason = "cidr_too_wide"
	reasonInvalidAccount     reason = "invalid_cloud_account"
	reasonInvalidApp         reason = "invalid_app"
	reasonUnknownTargetType  reason = "unknown_target_type"
	reasonWrongTargetFields  reason = "wrong_fields_for_type"
	reasonInvalidBasis       reason = "invalid_basis"
	reasonUnknownActivity    reason = "unknown_activity"
	reasonUnknownConstraint  reason = "unknown_constraint"
	reasonInvalidTimezone    reason = "invalid_timezone"
	reasonUnknownTimezone    reason = "unknown_timezone"
	reasonFlagMissing        reason = "flag_missing"
)

var reasonTexts = map[reason]string{
	reasonRequired:           "is required",
	reasonNotAllowed:         "is not allowed here, leave it out",
	reasonTooLong:            "is too long: a tester name has at most 200 characters, a contact 320 and notes 500",
	reasonTooMany:            "has too many items: at most 500 domains, targets or exclusions, and each activity or constraint once",
	reasonDuplicate:          "is listed twice",
	reasonNotNormalised:      "is not in its normalised spelling",
	reasonControlCharacters:  "contains control characters, remove them",
	reasonDisguisedText:      "contains invisible or direction-changing characters, remove them",
	reasonInvalidText:        "is not valid UTF-8 text",
	reasonUnsupportedVersion: "is not a grant version that this program can use here",
	reasonInvalidOrigin:      "is not a log origin: use 1 to 253 characters without spaces or a plus sign",
	reasonInvalidID:          "is not a valid identifier",
	reasonInvalidLength:      "does not have a length of 32 bytes",
	reasonInvalidTime:        "is not a usable time",
	reasonInvalidWindow:      "does not lie after the start",
	reasonWindowTooLong:      "is more than 90 days after the start",
	reasonEndsBeforeIssue:    "is not after the time of issue",
	reasonStartsTooLate:      "is more than 90 days after the time of issue",
	reasonInvalidDomain:      "is not a valid DNS host name",
	reasonDomainTooWide:      "is wider than one registrable domain, name the organisation's own domain or a host",
	reasonInvalidScheme:      "is not an http or https URL",
	reasonInvalidPath:        "has an invalid URL path: it starts with / and has no dot segments, empty segments, percent signs, backslashes, ?, # or ;",
	reasonInvalidCIDR:        "is not a valid address range",
	reasonCIDRTooWide:        "is a wider address range than /16 (IPv4) or /48 (IPv6), split it or name a smaller one",
	reasonInvalidAccount:     "is not a valid cloud account",
	reasonInvalidApp:         "is not a valid app",
	reasonUnknownTargetType:  "has an unknown type: use domain, url, cidr, cloud-account or app",
	reasonWrongTargetFields:  "has fields that do not belong to its type",
	reasonInvalidBasis:       "has a basis that does not follow from the organisation's domains, leave the basis out",
	reasonUnknownActivity:    "is not a known activity",
	reasonUnknownConstraint:  "is not a known constraint",
	reasonInvalidTimezone:    "is not a time zone name",
	reasonUnknownTimezone:    "is not an IANA time zone name that this program knows, check the spelling and letter case, for example Europe/London",
	reasonFlagMissing:        "applies only with the constraint business-hours-only, add that or leave the hours out",
}

func (r reason) Error() string { return "the value " + r.text() }

func (r reason) text() string {
	if text := reasonTexts[r]; text != "" {
		return text
	}
	return "is not valid"
}

// fieldError places a reason in its field. An error without a reason keeps the
// grant invalid under a general one.
func fieldError(field string, index int, err error) error {
	why, ok := errors.AsType[reason](err)
	if !ok {
		why = "invalid"
	}
	return &FieldError{Field: field, Index: index, Reason: string(why)}
}
