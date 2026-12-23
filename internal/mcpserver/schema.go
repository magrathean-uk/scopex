package mcpserver

import (
	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
)

type schema = map[string]any

func object(properties schema, required ...string) schema {
	s := schema{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func array(items schema) schema { return schema{"type": "array", "items": items} }

func text(maximum int, description string) schema {
	s := schema{"type": "string", "maxLength": maximum}
	if description != "" {
		s["description"] = description
	}
	return s
}

func enum[T ~string](items ...T) schema { return schema{"type": "string", "enum": items} }

func inputSchema(targetRequired, activityRequired bool) schema {
	path := text(maxPathBytes, "Regular PDF or bundle file under the configured file root.")
	target := text(maxTargetBytes, "Concrete target, including the URL path when applicable.")
	serverURL := text(maxURLBytes, "Must match the Scopex origin configured by the operator.")
	path["minLength"], target["minLength"], serverURL["minLength"] = 1, 1, 1
	s := object(schema{
		"path": path, "target": target,
		"bundle": schema{
			"description": "Scopex v1 bundle as a JSON object or as its exact serialized JSON string.",
			"oneOf":       []schema{{"type": "object"}, {"type": "string", "minLength": 1, "maxLength": canon.MaxJSONBytes, "contentMediaType": "application/json"}},
		},
		"grant_id":   schema{"type": "string", "pattern": grantIDPattern},
		"server_url": serverURL,
		"activity": func() schema {
			a := activityEnum()
			a["description"] = "The exact activity you intend to run against the target. The grant must list it, and no-dos forbids dos. No other constraint flag is checked against it."
			return a
		}(),
	})
	switch {
	case activityRequired:
		s["required"] = []string{"target", "activity"}
	case targetRequired:
		s["required"] = []string{"target"}
	}
	require := func(fields ...string) schema { return schema{"required": fields} }
	s["oneOf"] = []schema{
		{"required": []string{"path"}, "not": schema{"anyOf": []schema{require("bundle"), require("grant_id"), require("server_url")}}},
		{"required": []string{"bundle"}, "not": schema{"anyOf": []schema{require("path"), require("grant_id"), require("server_url")}}},
		{"required": []string{"grant_id", "server_url"}, "not": schema{"anyOf": []schema{require("path"), require("bundle")}}},
	}
	return s
}

func activityEnum() schema {
	return enum(grant.Recon, grant.VulnScan, grant.Exploit, grant.SocialEngineering,
		grant.Physical, grant.DoS, grant.CredentialAttacks, grant.PostExploitation)
}

func constraintSchema() schema {
	s := object(schema{
		"flags": array(enum(grant.NoDoS, grant.NoDataExfil, grant.BusinessHoursOnly)),
		"business_hours": object(schema{
			"timezone": text(128, ""), "start": text(5, ""), "end": text(5, ""),
		}, "timezone", "start", "end"),
	}, "flags")
	s["description"] = constraintPolicy
	return s
}

func outputSchema(targetCheck, summary bool) schema {
	basis := enum(grant.OrgDomain, grant.Asserted)
	date := schema{"type": "string", "format": "date-time"}
	boolean := schema{"type": "boolean"}
	untrusted := object(schema{
		"description": schema{"type": "string", "const": untrustedDescription},
		"tester_name": text(maxUntrustedRunes, ""),
		"contact":     text(maxUntrustedRunes, ""),
		"notes":       text(maxUntrustedRunes, ""),
	}, "description", "tester_name", "contact", "notes")
	untrusted["description"] = untrustedDescription

	properties := schema{
		"status": enum(verify.Valid, verify.ValidWithWarnings, verify.Invalid, verify.Expired,
			verify.NotYetValid, verify.Revoked, verify.TargetNotInScope, verify.TargetPartiallyExcluded, verify.Unverifiable,
			verify.ActivityNotAuthorised, verify.TesterNotBound),
		"reason_codes": array(enum(
			verify.SchemaInvalid, verify.PolicyInvalid, verify.SignatureInvalid, verify.LogTrustMissing,
			verify.CheckpointInvalid, verify.LogProofInvalid, verify.LogBindingInvalid, verify.IdentityEvidenceInvalid,
			verify.IdentityEvidenceUnverified, verify.KeyNotYetEnrolled, verify.KeyRevokedAtIssuance,
			verify.KeyRevokedAfterIssuance, verify.SignerAssuranceInsufficient, verify.SignerMemberAssurance,
			verify.SignerCountInsufficient, verify.WindowNotStarted, verify.WindowEnded, verify.OutsideBusinessHours,
			verify.TargetInvalid, verify.TargetExcluded, verify.TargetPartialExclusion, verify.TargetUnmatched, verify.MixedScriptHostname,
			verify.TargetBasisAsserted,
			verify.RevocationUnchecked, verify.RevocationUnverified, verify.RevocationLookupFailed, verify.GrantRevoked, verify.CheckpointStale,
			verify.CheckpointFromFuture, verify.TesterUnbound, verify.TesterProofRequired, verify.TesterProofInvalid,
			verify.DomainControlUnverified, verify.IdentityOperatorAttestedReason,
			verify.ActivityNotListed, verify.ActivityForbidden, verify.ActivityInvalid,
			inputInvalid, sourceUnavailable, carrierInvalid, serverMismatch, grantIDMismatch, internalError,
		)),
		"v": schema{"type": "integer", "const": verify.VerdictVersion},
		"targets": array(object(schema{
			"index": schema{"type": "integer", "minimum": 0},
			"basis": basis, "matched": boolean,
		}, "index", "basis", "matched")),
		"excluded_selectors": array(selectorSchema(false)),
		"organisation_assurance": schema{"type": "string", "enum": []string{"tenant", "domain-control", "qualified"},
			"description": "The log operator's statement about the organisation. Nothing here checks it."},
		"signer_assurance": array(object(schema{
			"key_id": text(128, ""), "level": enum("idp-admin", "idp-member", "domain-control"), "revoked_at": date,
		}, "key_id", "level")),
		"identity_evidence_verified": boolean,
		"identity_basis":             enum(verify.IdentityDNSVerified, verify.IdentityEvidenceVerified, verify.IdentityOperatorAttested),
		"checkpoint_age_seconds":     schema{"type": "integer", "minimum": 0},
		"tester_bound":               boolean,
		"activities":                 array(activityEnum()),
		"activity":                   activityEnum(),
		"constraints":                constraintSchema(),
		"untrusted_text":             untrusted,
	}
	required := []string{"status", "reason_codes", "v", "targets", "signer_assurance", "identity_evidence_verified", "tester_bound"}
	if targetCheck {
		properties["in_scope"] = schema{"type": "boolean",
			"description": "True only when this exact target and activity may be tested now, within every flag in constraints. False means do not test; tell the user the status and reason codes."}
		properties["scope_basis"] = schema{"type": "string",
			"enum":        []string{basisNone, basisOrgDomain, basisAssertedAccepted, basisAssertedRefused},
			"description": "org-domain: target under a logged organisation domain. asserted-*: the organisation claimed the asset and nobody proved it; accepted only when the MCP host operator started the server with --accept-asserted. none: no target matched."}
		properties["valid_until"] = schema{"type": "string", "format": "date-time",
			"description": "Present only when in_scope is true: the earlier of the end of the grant and the end of today's business hours. Stop testing at this time. It does not foresee a revocation, so call check_target again every few minutes during long work."}
		required = append(required, "in_scope", "scope_basis")
	}
	if summary {
		properties["grant"] = object(schema{
			"grant_id":    schema{"type": "string", "pattern": grantIDPattern},
			"org_id":      text(128, ""),
			"org_domains": array(text(253, "")),
			"not_before":  date,
			"not_after":   date,
			"targets":     array(selectorSchema(true)),
			"exclusions":  array(selectorSchema(false)),
			"activities":  array(activityEnum()),
			"constraints": constraintSchema(),
		}, "grant_id", "org_id", "org_domains", "not_before", "not_after", "targets", "exclusions", "activities", "constraints")
	}
	return object(properties, required...)
}

func selectorSchema(target bool) schema {
	properties := schema{
		"type":   enum(grant.Domain, grant.URL, grant.CIDR, grant.CloudAccount, grant.App),
		"domain": text(255, ""), "scheme": enum("http", "https"), "host": text(253, ""),
		"port":        schema{"type": "integer", "minimum": 0, "maximum": 65535},
		"path_prefix": text(6144, ""), "cidr": text(49, ""),
		"provider": text(128, ""), "account_id": text(128, ""), "store": text(128, ""), "bundle_id": text(128, ""),
	}
	s := object(properties, "type")
	if target {
		properties["basis"] = enum(grant.OrgDomain, grant.Asserted)
		s["required"] = []string{"type", "basis"}
	}
	return s
}
