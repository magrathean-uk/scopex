package oidc

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

type directoryClient struct{ client *http.Client }

func (d directoryClient) IsAdministrator(ctx context.Context, accessToken, subject, email string) bool {
	// Directory user IDs and the Google OIDC subject are stable account IDs.
	u := "https://admin.googleapis.com/admin/directory/v1/users/" + url.PathEscape(subject) +
		"?fields=id%2CprimaryEmail%2CisAdmin%2Csuspended&viewType=admin_view"
	var user struct {
		ID        string `json:"id"`
		Email     string `json:"primaryEmail"`
		Admin     bool   `json:"isAdmin"`
		Suspended bool   `json:"suspended"`
	}
	_, err := delegatedJSON(ctx, d.client, u, accessToken, &user)
	return err == nil && user.ID == subject && strings.EqualFold(user.Email, email) && user.Admin && !user.Suspended
}

type graphClient struct{ client *http.Client }

func (g graphClient) VerifiedDomains(ctx context.Context, accessToken, tenant string) ([]string, bool, error) {
	var org struct {
		ID      string `json:"id"`
		Domains []struct {
			Name string `json:"name"`
		} `json:"verifiedDomains"`
	}
	code, err := delegatedJSON(ctx, g.client, "https://graph.microsoft.com/v1.0/organization/"+url.PathEscape(tenant)+
		"?$select=id,verifiedDomains", accessToken, &org)
	if code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil || org.ID != tenant || org.Domains == nil {
		return nil, false, ErrIdentity
	}
	domains := make([]string, 0, len(org.Domains))
	for _, domain := range org.Domains {
		domains = append(domains, domain.Name)
	}
	return domains, true, nil
}

func delegatedJSON(ctx context.Context, client *http.Client, u, token string, result any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, ErrIdentity
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	return requestJSON(client, req, result)
}
