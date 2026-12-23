package mcpserver

import (
	"errors"
	"strings"

	"github.com/magrathean-uk/scopex/internal/grant"
)

// AcceptedClaim is an organisation whose own claim to an asset the operator of
// this server has checked. A selector limits it to the assets that were checked.
type AcceptedClaim struct {
	OrgID    string
	Selector *grant.Selector
}

// ParseAcceptedClaim reads ORG_ID or ORG_ID=SELECTOR.
func ParseAcceptedClaim(value string) (AcceptedClaim, error) {
	id, raw, narrowed := strings.Cut(value, "=")
	// The flag was a switch once. Its old values must not pass as the name of an
	// organisation, because the operator would believe that it still works.
	if !grant.ValidID(id) || strings.EqualFold(id, "true") || strings.EqualFold(id, "false") {
		return AcceptedClaim{}, errors.New("not an organisation ID")
	}
	claim := AcceptedClaim{OrgID: id}
	if narrowed {
		selector, err := grant.ParseSelector(raw)
		if err != nil {
			return AcceptedClaim{}, errors.New("not a target after the organisation ID")
		}
		claim.Selector = &selector
	}
	return claim, nil
}

// acceptsClaim reports whether the operator checked the organisation's claim to
// this target.
func (s *Service) acceptsClaim(orgID, target string) bool {
	query, err := grant.ParseTarget(target)
	if err != nil || orgID == "" {
		return false
	}
	for _, claim := range s.claims {
		if claim.OrgID == orgID && (claim.Selector == nil || claim.Selector.Matches(query)) {
			return true
		}
	}
	return false
}
