package oidc

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type directoryClient struct{ client *http.Client }

func (d directoryClient) IsAdministrator(ctx context.Context, accessToken, subject, email string) (bool, error) {
	// Directory user IDs and the Google OIDC subject are stable account IDs.
	u := "https://admin.googleapis.com/admin/directory/v1/users/" + url.PathEscape(subject) +
		"?fields=id%2CprimaryEmail%2CisAdmin%2Csuspended&viewType=admin_view"
	status, raw, err := delegated(ctx, d.client, u, accessToken)
	if status == http.StatusNotFound || (status == http.StatusForbidden && err == nil && !usageLimit(raw)) {
		return false, nil
	}
	var user struct {
		ID        string `json:"id"`
		Email     string `json:"primaryEmail"`
		Admin     bool   `json:"isAdmin"`
		Suspended bool   `json:"suspended"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &user) != nil {
		return false, unavailable("directory", status)
	}
	return user.ID == subject && strings.EqualFold(user.Email, email) && user.Admin && !user.Suspended, nil
}

// usageLimit reports a 403 that is about the operator's Google project (quota
// used up, API not enabled) and says nothing about the user.
func usageLimit(raw []byte) bool {
	type reason struct {
		Domain string `json:"domain"`
	}
	var answer struct {
		Error struct {
			Errors []reason `json:"errors"`
		} `json:"error"`
	}
	return json.Unmarshal(raw, &answer) == nil && slices.Contains(answer.Error.Errors, reason{"usageLimits"})
}

type graphClient struct{ client *http.Client }

func (g graphClient) VerifiedDomains(ctx context.Context, accessToken, tenant string) ([]string, bool, error) {
	var org struct {
		ID      string `json:"id"`
		Domains []struct {
			Name string `json:"name"`
		} `json:"verifiedDomains"`
	}
	status, raw, err := delegated(ctx, g.client, "https://graph.microsoft.com/v1.0/organization/"+url.PathEscape(tenant)+
		"?$select=id,verifiedDomains", accessToken)
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &org) != nil || org.ID != tenant || org.Domains == nil {
		return nil, false, unavailable("verified_domains", status)
	}
	domains := make([]string, 0, len(org.Domains))
	for _, domain := range org.Domains {
		domains = append(domains, domain.Name)
	}
	return domains, true, nil
}

func delegated(ctx context.Context, client *http.Client, u, token string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	return request(client, req)
}
