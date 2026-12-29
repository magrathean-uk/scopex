# Scopex wire formats and Go contract

The module is `github.com/magrathean-uk/scopex`. The packages below are internal to this module and shared by the CLI, service, PDF, MCP and anchoring code.

## Encoding

- Grants and public leaves use UTF-8 RFC 8785 JSON. Hash the complete canonical bytes with SHA-256. Pass exact grant bytes, including when extracting the grant member from a bundle. Bundle encoders emit canonical JSON.
- Byte strings, SHA-256 digests and proof hashes are padded standard base64. Checkpoint notes are JSON strings preserving the exact signed-note bytes. WebAuthn's inner challenge uses unpadded base64url.
- Timestamps use UTC RFC 3339, with fractional seconds when needed. Grant and daily windows are inclusive at the start and exclusive at the end. Tree sizes and leaf indices are exact integers. Leaf indices start at zero.
- Wire objects reject unknown or duplicate members. Optional members are omitted, except `port` in a selector (see below). Empty list fields are `[]`. New grants are `v:2`; version 1 grants stay readable and verifiable, but nobody signs or issues a new one. The bundle has `v:1`, the verdict `v:4`, and the revocation query and answer `v:2`. Public leaves have no version field and keep the log's first schema.

## Grant and signatures

| Object | Members |
|---|---|
| Grant | `v`, `log_origin` (required in version 2, absent in version 1), `grant_id`, `org_id`, `org_domains`, `tester`, `targets`, `exclusions`, `not_before`, `not_after`, `activities`, `constraints`, `contact`, `notes`, `salt`, `issued_at` |
| Tester | `name`, `public_key` (raw Ed25519) |
| Constraints | `flags`, optional `business_hours` with `timezone` (IANA), `start`, `end` (local HH:MM) |
| Signature | `key_id`, `alg`, `sig`, plus `authenticator_data` and `client_data_json` for WebAuthn |

`grant_id` is 16 random bytes in uppercase unpadded base32. `salt` is 32 random bytes. Limits include 500 Unicode scalar values in notes, 90 days per grant, 500 targets, 500 exclusions and 16 distinct signatures. Organisation and key identifiers have 1–128 ASCII letters, digits, dots, underscores or hyphens and begin with a letter or digit. A decoder refuses a grant, a bundle, a revocation query or a revocation status in which any array has more than 4096 elements. It counts them before it builds anything from them.

`log_origin` names the one log that may issue the grant, exactly as in the checkpoints of that log: 1 to 253 characters without control characters, white space or `+`. A verifier refuses a version 2 grant whose `log_origin` differs from the origin it pinned.

Some rules bind only a new grant, because they depend on the build or on policy: `not_before` is at most 90 days after `issued_at`, every target name lies at or under a registrable domain, each `basis` is the one that follows from the organisation's domains, the time zone is a known IANA name in its exact spelling, and the log origin, tester name, contact, notes and URL paths hold no invisible or direction-changing characters. A grant that breaks them and is already signed stays readable and can be revoked.

Constraint flags and activities are fixed lists. An action that falls under two activities needs both in the grant. If it is not clear which one applies, ask the signer before you act.

| Activity | Meaning | Examples | Boundary |
|---|---|---|---|
| `recon` | Find and identify hosts, services and public information, without testing for weaknesses. | DNS and certificate searches, port and version scans, following the links of a site | Asking for a path or sending input in order to find a weakness is `vuln-scan`. |
| `vuln-scan` | Check for weaknesses with probes that show one is likely, without using it. | Vulnerability scanners, asking for known configuration files, a harmless marker in a parameter, comparing versions with advisories | Reading data through the weakness, running code or getting past an access control is `exploit`, even as a proof. A path traversal that returns a file is `exploit`. |
| `exploit` | Use a weakness to gain access, read data or run code, as far as needed to prove it. | Reading one row through SQL injection, a command such as `id`, bypassing a login through a flaw | Anything done from the access after the proof is `post-exploitation`. Guessing or trying credentials is `credential-attacks`. |
| `social-engineering` | Deceive or persuade people. | Phishing mail, pretext calls, a prepared USB stick handed to staff | Entering a building as well needs `physical`. Trying the passwords collected needs `credential-attacks`. |
| `physical` | Enter premises or touch equipment. | Tailgating, opening locks, plugging a device into a network socket | Tests over the network, wireless included, are not `physical`, wherever the tester stands. |
| `dos` | Deliberately overload or interrupt a service. | Load floods, requests that exhaust memory, locking out accounts on purpose | An ordinary scan at a careful rate is not `dos`. A probe that is known to crash the service is. |
| `credential-attacks` | Guess, crack, capture or try passwords, keys, tokens or other credentials. | Password spraying, default passwords, credential stuffing, cracking hashes, relaying a login | Signing in with an account that the organisation supplied for the test is not a credential attack. |
| `post-exploitation` | Act from access already gained. | Raising privileges, moving to other systems, collecting data, setting up persistence | The step that gained the access is `exploit` or `credential-attacks`. Every further system must be a target of the grant itself. |

Constraint flags are `no-dos`, `no-data-exfil`, `business-hours-only`. The daily business-hours window applies every local calendar day. A caller checks the requested operation against the signed activities and non-time constraints. The verifier checks a requested activity against the signed list and `dos` against `no-dos`. It never checks `no-data-exfil`, which the caller must respect itself.

Time zone names are those of the IANA database in their exact letter case. The CLI, server and MCP binaries carry IANA release 2026c and never use the machine's time zone files. The checkpoint witness does not interpret grants. A build that does not have the zone of a signed grant answers `unverifiable` with `timezone_unknown`.

A target contains a `type`, the fields from the table and a `basis` of `org-domain` or `asserted`. Exclusions use the same selector without a basis.

| Type | Selector fields and matching |
|---|---|
| `domain` | `domain`, ASCII IDNA, lower case, no trailing dot. `*.` matches exactly one subdomain label. Matches a DNS hostname or the DNS host of a URL. |
| `url` | `scheme`, `host`, `port`, `path_prefix`. Scheme and effective port must agree. Path prefixes match whole segments. A default HTTP/HTTPS port is written as 0. |
| `cidr` | `cidr`, masked IPv4/IPv6 prefix. IPv4-mapped literals use IPv4 matching. Applies to IP literals and URL IP hosts. Basis is always `asserted`. |
| `cloud-account` | `provider`, `account_id`. Query spelling is `cloud-account:provider:id`. |
| `app` | `store`, `bundle_id`. Query spelling is `app:store:bundle-id`. |

`port` is present in every selector of every type, in targets and exclusions. It is 0 when it is the scheme's default or does not apply, so a `domain` or `cidr` selector is signed with `"port":0`. `testdata/golden/grant.json` shows it. A grant without the member is rejected as not canonical.

Targets have a breadth limit. A `cidr` target is at most an IPv4 `/16` or an IPv6 `/48`. A `domain` target (after removing `*.`) and the DNS host of a `url` target must be, or lie under, a registrable domain, so `*.com` and `co.uk` are refused. A wildcard whose names are public suffixes themselves, such as `*.kawasaki.jp`, is refused too. What counts as registrable depends on the public suffix list in the build, so this rule is applied when a grant is made and issued. A build that finds a name target of a signed grant too wide treats that target as not matching and still reads the rest. A `cidr` target that is too wide makes the grant `invalid` with `schema_invalid` in every build. Exclusions have no breadth limit.

In targets, URL paths are case-sensitive and decoded once. Dot segments, encoded separators, repeated slashes, backslashes, semicolons and literal percent signs in paths are rejected. A trailing slash on a non-root selector prefix is removed. A queried dot segment is also rejected when spaces follow the dots (`..%20`). Use a concrete URL when testing a URL so path exclusions apply. Provider and store names are folded to lower case, and the account and bundle identifiers are case-sensitive. The mixed-script flag checks each decoded IDNA label. Latin letters may share a label with Japanese, Chinese or Korean ones in the combinations of the highly restrictive profile of Unicode Technical Standard 39. Every other mix is flagged.

Exclusion paths match more widely than target paths, so that another spelling of an excluded path stays excluded. For a URL with the same scheme, host and effective port, the comparison ignores letter case, trailing dots and spaces in each segment, and empty segments, and it resolves `.` and `..`. With `/admin` excluded, `/Admin`, `/admin.`, `//admin` and `/public/../admin` are excluded too. Unicode forms that look or read the same are compared as equal (compatibility decomposition, NFKD), so with `/café` excluded, both the composed and the decomposed spelling are excluded, and so are full-width letters, dots and slashes. Such an ambiguous path never matches a target.

The same path on the same host under another scheme or port gives `target-partially-excluded`, because the same application often answers there too. An excluded root path, such as `https://app.example.test:9090/`, therefore denies URL queries on the other ports of that host as well. An exclusion strictly below the queried path does not change the status: the verdict lists it in `excluded_selectors` with `exclusion_below_target`. A verdict covers the queried URL only, not the tree below it.

Every signature is made for one purpose, so that a signature on a revocation never counts for a grant. For a version 2 grant the message is the text `scopex grant v2`, a zero byte and the 32 digest bytes. For a revocation it is `scopex grant revocation v2`, a zero byte and the 32 bytes of the revocation digest, also when the grant has version 1. An `ed25519` signature covers the message itself. For a `webauthn` key the challenge is the SHA-256 of the message. Signatures on version 1 grants, and revocations logged before version 2, cover the bare digest, or use it as the challenge. They still verify, but nobody makes new ones.

A `webauthn` key is a deterministic CTAP2 COSE_Key for P-256 ES256 or Ed25519 EdDSA. Its assertion signs the authenticator data followed by SHA-256 of the original client data, with ES256 applying its usual SHA-256. Caller policy pins the RP ID and permitted origins. User presence is required and ES256 signatures use strict low-S DER. Use `sig.CanonicalES256Signature` to normalise a browser's valid DER signature before publishing an envelope.

## Log

Every leaf contains `type` and `org_id`.

| Type | Additional members |
|---|---|
| `org.register` | `domains`, `method`, `level`, `evidence_digest` |
| `key.add` | `key_id`, `public_key`, `alg`, `assurance`, optional `role_title`, `added_at` |
| `key.revoke` | The `key.add` enrolment fields plus `revoked_at` |
| `grant.issue` | `grant_digest`, `signer_key_ids` (unique and sorted), `issued_at` |
| `grant.revoke` | `grant_digest`, `revoked_at`, `revocation_signature` |

Identity method/level pairs are `oidc-tenant/tenant`, `dns/domain-control` and `eseal/qualified`. Signer assurances are `idp-admin`, `idp-member` and `domain-control`. The public grant commitment is the digest of the salted grant. `issued_at` is the time at which the text of the grant was fixed, copied from the grant. The last signature and the publication can follow later, with `scopexd` up to 14 days. Only the times of the signed checkpoints bound the publication.

The revocation digest is the SHA-256 of a canonical leaf-shaped intent containing `type:"grant.revoke"`, `org_id`, `grant_digest` and `revoked_at`. The file that `scopex grant sign-revocation` writes for `scopex grant revoke --signature` is the complete canonical `grant.revoke` leaf, so it has no format of its own.

The C2SP checkpoint is a signed note with origin, decimal size, padded base64 RFC 6962 root, and one `scopex-timestamp <UTC RFC3339>` extension. Authenticate the expected origin and Ed25519 note key independently of the bundle. Inclusion proofs have `index` and `hashes`. Consistency proofs have `from`, `to` and `hashes`. Paths are RFC 6962 ordered.

## Bundle and verdict

The bundle contains `v`, `grant`, `signatures`, `org`, `keys`, `grant_entry`, `checkpoint`, and optionally `cosignatures`, `timestamp_proof`, `identity_evidence`. Each proved entry is `{entry,proof}`. Each member of `keys` has `enrolment` and optionally `revocation`, both proved entries. Cosignatures are opaque byte strings in a list. The timestamp proof and identity evidence are opaque byte strings. Supplied identity evidence must match the registration commitment. Pass an `IdentityVerifier` to check provider or domain evidence and obtain `identity_evidence_verified:true`.

The verdict contains `v`, `status`, `reason_codes`, `targets` (zero-based `index`, `basis`, `matched`), optional `organisation_assurance` (the operator's statement), `signer_assurance` (`key_id`, `level`, optional `revoked_at`), `identity_evidence_verified`, optional `checkpoint_age_seconds`, `tester_bound` and optional `untrusted_text`. The latter carries `tester_name`, `contact` and `notes` as data. `matched` is set in the target check, so it is false for every target in a verdict that ended before it. Status and reason constants are exported from `verify`, and `verify.Reasons()` returns all reason codes in the order of the table below. Store admission rejects a retired key for new issuance. A proved revocation at or before issuance invalidates the grant, as does a revocation leaf preceding the issuance leaf. An authenticated later revocation is reported.

An append-only inclusion proof authenticates a present revocation and cannot establish its absence. Use the signed revocation status for that. Without it a verdict carries `revocation_unchecked` and is never plain `valid`, whatever the age of the checkpoint, because a revoked grant can be put into a fresh bundle. The checkpoint of a bundle may be 24 hours old by default. The default requires one signer key, and gives a warning when fewer keys above `idp-member` signed than the minimum asks for. `MinimumSigners` counts distinct signer keys, not people: one person with two enrolled keys counts twice.

A tester proves possession of the key in the grant with an Ed25519 signature over `scopex tester proof v2`, a NUL byte and the RFC 8785 JSON of these four members:

```json
{"audience":"https://scopex.example.test","grant_digest":"<base64>","nonce":"<base64 of 32 bytes>","target":"https://ok.example.test/api"}
```

`audience` is the public origin of the verifier, or `local` when one process makes and checks the proof. `target` is the exact query string that the verifier was asked about. scopexd refuses a request whose `target` has more than 4,096 bytes. Each side builds the message from its own values and never takes the audience from the other side. The verifier generates, keeps and consumes each nonce.

## Verdict reference

Code inside this module compares `v` with `verify.VerdictVersion`, never a literal. The package is internal, so every other consumer pins the version it was written for, now 4. It must deny on any other version and on any status or reason code that it does not know. `testdata/golden/verdict.json` is an example.

### Verdict fields

| Member | Meaning |
|---|---|
| `excluded_selectors` | Optional. With status `target-partially-excluded`: the exclusions that cover part of the target, or the same path on another scheme or port. With `exclusion_below_target`: the URL exclusions below the queried URL. |
| `identity_basis` | `dns-verified` (every signing key listed in live DNS under a logged domain that covers the matched target, see [DNS identity](#dns-identity)), `evidence-verified` (caller's `IdentityVerifier` accepted the organisation evidence), `operator-attested` (only the log operator vouches). Present once signatures and log binding are authenticated, as are `activities`, `constraints` and `untrusted_text`, also when a later check refuses the grant. |
| `activities` | The grant's signed activities. |
| `constraints` | The grant's signed constraints (`flags`, optional `business_hours`). |
| `activity` | Optional. The requested activity, echoed when it is a known enum value. |

### Statuses

| Status | Meaning |
|---|---|
| `valid` | Every check that the policy asks for passed, and a verified revocation status is among them. It covers only the activity in `activity`, and without that member no activity at all. The status alone does not authorise testing, see below. |
| `valid-with-warnings` | A signed, in-date grant with a named weakness, for example that nobody was asked about a revocation. |
| `invalid` | The bundle, a signature, a log proof or a signer fails, or the caller's signer policy is not met. |
| `expired` | The grant's window has ended. |
| `not-yet-valid` | The window has not started, or the time is outside the daily hours. |
| `revoked` | The grant is revoked. This is checked before the window and the target. |
| `target-not-in-scope` | The target is malformed, excluded or not covered. |
| `target-partially-excluded` | The target is covered, but a URL exclusion applies to part of it, or to the same path on another scheme or port. |
| `activity-not-authorised` | The requested activity is unknown, not granted or forbidden. |
| `tester-unbound` | The policy requires a tester proof and none was supplied. |
| `unverifiable` | The verifier lacks a setting, a usable time, a time zone, a DNS answer, enough witnesses or a fresh enough answer to decide. |

A consumer must not act on `valid-with-warnings` unless its operator has explicitly accepted each warning reason present. `check_target` in scopex-mcp reports `in_scope: false` for it, with two exceptions that its operator can switch on: `target_basis_asserted` with `--accept-asserted`, and `revocation_unchecked` with `--accept-unchecked-revocation`. Every other status denies. `valid` covers only the activity echoed in `activity`: without that member, no activity was checked, the verdict carries `activity_unchecked` and authorises no test. `valid` can carry informational reason codes. The verdict reports what was checked, and the tool that consumes it decides: `check_target` always needs an activity and answers with `in_scope`, by the rule in [MCP.md](MCP.md#agent-decision-rule).

### Reason codes

The verifier runs its checks in the order of this table and stops at the first one that settles the status. A warning sets `valid-with-warnings` and an informational code leaves the status alone. Both stay in the list when a later check refuses the grant. A verdict that ends in a check from `key_revoked_at_issuance` to `signer_assurance_insufficient`, and so before the revocation check, carries `revocation_unchecked` as well.

| Code | Status effect |
|---|---|
| `schema_invalid` | `invalid`: the bundle or grant is malformed, not canonical or beyond a limit. |
| `policy_invalid` | `unverifiable`: the caller's policy or time is unusable, or a signature is a passkey signature and the policy has no RP ID or no permitted origin. |
| `signature_invalid` | `invalid`: a signature does not verify, was made for another purpose, or has no matching key in the bundle. |
| `log_trust_missing` | `unverifiable`: the policy has no log origin or no log key. |
| `checkpoint_invalid` | `invalid`: the checkpoint is not signed by the pinned log key for the pinned origin. |
| `log_origin_mismatch` | `invalid`: the signed grant names another log than the pinned one. A version 1 grant names none. |
| `witness_unchecked` | Informational: the policy has no witness keys, so a fork of the log would not be noticed. |
| `witness_quorum_unmet` | `unverifiable`: the policy has witness keys, and the bundle checkpoint lacks a valid quorum of cosignatures or the quorum is older than `MaxWitnessAge`. |
| `log_proof_invalid` | `invalid`: an entry is not proved to be in the log. |
| `log_binding_invalid` | `invalid`: the entries are in the log but do not belong to this grant, its organisation or its signers, or stand in the wrong order. Duplicate or unmatched signer keys give this code before the signatures are checked. A signer key whose log entries do not fit gives it only after the identity evidence check. |
| `identity_evidence_invalid` | `invalid` when the evidence differs from the logged commitment, `unverifiable` when the caller's `IdentityVerifier` refuses it. |
| `identity_evidence_unverified` | Informational: the policy has no `IdentityVerifier`. |
| `key_not_yet_enrolled` | `invalid`: a signer key was added after the grant was issued. |
| `identity_lookup_failed` | Informational: a DNS lookup failed or timed out, so a signing key that was not found is not proved to be missing. |
| `domain_control_unverified` | Informational: DNS did not confirm a logged `domain-control` level, or no DNS check ran. A signer key with that level is then reported and treated as `idp-member`, so `signer_member_assurance` and `RequireStrongSigners` follow. For the organisation's own level the code only informs. |
| `key_not_in_dns` | `valid-with-warnings`: a domain that was asked, or one of its parents up to the registrable domain, publishes key records and a signing key is not among them, whatever level the log claims. |
| `key_revoked_at_issuance` | `invalid`: a signer key was revoked at or before issuance. A signed revocation status can also give this later, in the revocation check. |
| `key_revoked_after_issuance` | `valid-with-warnings`: a signer key was retired after the grant was issued. A signed revocation status can also give this later. |
| `identity_operator_attested` | Informational with default policy; `valid-with-warnings` when `RequireIndependentIdentity` is set. |
| `signer_count_insufficient` | `invalid`: fewer distinct signer keys than `MinimumSigners`. |
| `signer_assurance_insufficient` | `invalid`: `RequireStrongSigners` is set and too few keys are above `idp-member`. `unverifiable` when only a failed DNS lookup stands in the way. |
| `signer_member_assurance` | `valid-with-warnings`: fewer keys above `idp-member` signed than `MinimumSigners` asks for. Member signatures beside enough stronger ones give no warning. |
| `revocation_unchecked` | `valid-with-warnings`: the policy has no revocation source. Without the lookup the verdict is never plain `valid`. |
| `revocation_unverified` | `valid-with-warnings` at most: a revocation answer was unsigned (legacy `RevocationLookup`/`KeyRevocationLookup`), failed verification, was stale, or the signed lookup failed. The 24 hour bundle checkpoint limit still applies. The legacy key lookup gives this earlier, with the signer keys. |
| `revocation_lookup_failed` | `unverifiable`: a legacy unsigned lookup failed. The legacy key lookup gives this earlier, with the signer keys. |
| `revocation_signature_unverified` | Comes with status `revoked`: the logged revocation carries no signature that could be verified against an enrolled key of the organisation. It still denies, but only the log operator is shown to stand behind it. |
| `grant_revoked` | `revoked`: a revocation of the grant is proved, or reported by a legacy unsigned lookup. |
| `window_not_started` | `not-yet-valid`: before `not_before` or `issued_at`. |
| `window_ended` | `expired`: at or after `not_after`. |
| `timezone_unknown` | `unverifiable`: this build does not know the time zone of the daily hours. Use a newer build. |
| `outside_business_hours` | `not-yet-valid`: outside the daily hours. This is also the answer when no permitted hour is left before `not_after`, so do not wait on it without comparing the two. |
| `target_invalid` | `target-not-in-scope`: the query is malformed or ambiguous. |
| `mixed_script_hostname` | `valid-with-warnings`: a label of the queried hostname mixes writing scripts. |
| `target_excluded` | `target-not-in-scope`: an exclusion covers the target. |
| `target_unmatched` | `target-not-in-scope`: no target in the grant covers it. A target that is wider than a registrable domain in this build covers nothing. |
| `target_basis_asserted` | `valid-with-warnings`: the matched target is not under a logged organisation domain, or the grant itself labels it `asserted` (always for CIDR, private and special-purpose ranges). |
| `target_partially_excluded` | `target-partially-excluded`: a bare host, IP or domain query overlaps a URL exclusion, or a URL query lies in an excluded path of the same host under another scheme or port. A query names one host, address or URL, so check a range address by address. |
| `exclusion_below_target` | Informational: `excluded_selectors` lists URL exclusions on the same host below the queried URL. Do not crawl into them. |
| `activity_unchecked` | Informational: the policy names no activity, so the verdict covers the target only. |
| `activity_invalid` | `activity-not-authorised`: the requested activity is not a known enum value. |
| `activity_not_listed` | `activity-not-authorised`: the requested activity is not in the grant. |
| `activity_forbidden_by_constraint` | `activity-not-authorised`: a constraint flag forbids it (`dos` with `no-dos`). |
| `checkpoint_from_future` | `unverifiable`: the bundle checkpoint is more than 5 minutes ahead of the verifier's time. |
| `checkpoint_stale` | `unverifiable`: the bundle checkpoint is older than `MaxCheckpointAge` (default 24 hours) and no verified revocation answer renews it. |
| `tester_proof_invalid` | `invalid`: the supplied tester proof fails, or was made for another verifier, grant or target. |
| `tester_proof_required` | `tester-unbound`: `RequireTester` is set and no tester proof was supplied. |
| `tester_unbound` | Informational: no tester proof was supplied and the policy does not require one. |

### Policy fields (`verify.Policy`)

The pinned log (`LogOrigin`, `LogVerifierKey`), the passkey settings (`WebAuthn`), `MinimumSigners`, `RequireStrongSigners` and `MaxCheckpointAge` are described above. The other fields are:

| Field | Default and effect |
|---|---|
| `RevocationStatus RevocationStatusLookup` | Nil: the best result is `valid-with-warnings` with `revocation_unchecked`. When set, takes precedence over the legacy unsigned lookups. A verified answer renews freshness; anything else adds `revocation_unverified`. |
| `MaxRevocationAge time.Duration` | Zero means 10 minutes (`DefaultMaxRevocationAge`). Maximum age of the status checkpoint. |
| `KeyIdentity KeyIdentityVerifier` | Nil: no DNS check, `identity_basis` cannot be `dns-verified`, and a `domain-control` level does not count. Use `verify.DNSIdentity{Resolver, Timeout}`. `verify.Memoise` keeps the answers for several verifications of one request. |
| `RequireIndependentIdentity bool` | False. True makes `operator-attested` give `valid-with-warnings`. |
| `Witnesses WitnessVerifier` | Nil adds `witness_unchecked`. When set, the bundle's checkpoint must carry the quorum. Use `cosign.Policy{Keys, Require}`; `Require` 0 means every key, and a policy without keys fails. |
| `MaxWitnessAge time.Duration` | Zero means no limit. Maximum age of the quorum, by the times that the witnesses signed. |
| `Activity grant.Activity` | Empty skips the check and adds `activity_unchecked`. Set it from the caller's requested activity (MCP `activity` input). |
| `RequireTester bool` | False. True makes a missing tester proof give `tester-unbound`. |

`Revocations` and `KeyRevocations` remain for a local unsigned source: `--db` without `--log-key` in `scopex bundle verify` and `scopex pdf verify`. A server is always asked for the signed status. They can deny but never support plain `valid`.

### DNS identity

`verify.DNSIdentity` looks up `_scopex.<org domain>.` TXT through the injected `TXTResolver` (`*net.Resolver` satisfies it). It asks all domains in parallel under one timeout (default 3 seconds, `DefaultDNSTimeout`). It also asks the parents of each domain up to and including the registrable domain, for example `_scopex.example.test.` for a logged `www.example.test`, because the operator chooses which domains it logs. At most 64 parents are asked, registrable domains first. A key is accepted when a record value, after trimming spaces, is `scopex-key=<padded base64 sig.KeyFingerprint>`; several records are allowed, and a bare base64 fingerprint (the enrolment format in API.md) is also accepted. The result has three parts:

- `Accepted`: the fingerprints that are listed under the domains themselves. A record of a parent never accepts a key.
- `Published`: at least one well-formed key record exists under the domains or their parents. A signing key that is not accepted then gives `key_not_in_dns`. Records of the parents do not count if they list every signing key that the domains themselves lack. Other TXT values do not count.
- `Failed`: at least one lookup failed or timed out, or there were more parents than the limit. A signing key that is not accepted then gives `identity_lookup_failed`. An answer that no such record exists is not a failure.

The check follows the target. When the query matches a target with basis `org-domain`, only the logged domains that cover every such match, and their parents, are asked. `dns-verified` and a kept `domain-control` level depend on the keys listed under those domains, not under their parents. A key listed only under another domain of the organisation does not count. When no `org-domain` target matches, all logged domains and their parents are asked, and the result is never `dns-verified` if the organisation has more than one. Names below a logged domain are not asked, so publish the key records at the registrable domain, and also at each logged domain below it.

### Signed revocation status

Types in `verify`: `RevocationQuery` (with `Valid`), `RevocationStatus`, `RevocationStatusLookup` (method `LookupRevocations(ctx, RevocationQuery) (RevocationStatus, error)`), `RevocationStatusFunc`, `AbsenceNote`, `DecodeRevocationQuery` and `DecodeRevocationStatus` (strict, canonical, at most 256 KiB). For in-process answers use `evidence.Revocations{Store, Signer, Now}` or `evidence.Status(reader, query, signer, now)`.

Query: `v` (2), `org_id`, `grant_digest`, `signer_key_ids` (the grant's sorted signer IDs, all of them), `from` (the bundle checkpoint's tree size).

```json
{"from":5,"grant_digest":"q9B...=","org_id":"demo","signer_key_ids":["key-1"],"v":2}
```

Response: `v` (2), `checkpoint` (a signed note from the log key, current tree size), `consistency` (`from` = query `from`, `to` = checkpoint size, `hashes`), `revocations` (always a list: proved `grant.revoke` and `key.revoke` leaves for the queried subjects, each `{entry,proof}` with inclusion under `checkpoint`), `revoking_key` when `revocations` holds a `grant.revoke` leaf (the proved `key.add` leaf of the key that signed it), and `not_revoked` when any queried subject has no revocation. `not_revoked` is a signed note by the same log key whose text is the RFC 8785 JSON below plus a newline:

```json
{"checkpoint_digest":"<base64 SHA-256 of the exact checkpoint string>","grant_digest":"<only if the grant is not revoked>","key_ids":["<unrevoked queried keys>"],"org_id":"demo","tree_size":7,"type":"scopex.revocation.not-revoked","v":2}
```

```json
{"checkpoint":"scopex\n7\nfV1...=\nscopex-timestamp 2026-12-05T12:30:00Z\n\n— scopex Az3...=\n","consistency":{"from":5,"hashes":["..."],"to":7},"not_revoked":"{\"checkpoint_digest\":\"...\",\"grant_digest\":\"q9B...=\",\"key_ids\":[\"key-1\"],\"org_id\":\"demo\",\"tree_size\":7,\"type\":\"scopex.revocation.not-revoked\",\"v\":2}\n\n— scopex Az3...=\n","revocations":[],"v":2}
```

`testdata/golden/revocation-query.json` and `testdata/golden/revocation-status.json` are complete examples for a revoked grant.

The verifier first authenticates the checkpoint under the pinned origin and key. It then keeps every revocation leaf that proves inclusion under that checkpoint and belongs to the queried subjects, whatever its `revoked_at` says. A time after the checkpoint, or for a `grant.revoke` leaf before the grant's `issued_at`, only makes the answer incomplete. A `key.revoke` leaf must follow the key's enrolment and agree with any revocation in the bundle.

A kept revocation always applies, because a revocation is permanent. A kept `grant.revoke` gives `revoked` even if the checkpoint is stale or too far ahead, if the rest of the answer is incomplete, if its time is after the verifier's own clock, or if the leaf stands before the bundle's `grant.issue` leaf: logging a revoked grant again does not bring it back. Only the legacy unsigned lookup compares the revocation time with the time of the question.

For a kept `grant.revoke` the verifier also checks who signed it. `revoking_key` must be a proved `key.add` leaf of the same organisation, logged before the revocation, with the key ID and algorithm of `revocation_signature`, and the signature must verify over the revocation digest. Signatures in the version 1 form, over the bare digest, stay valid. If any of this fails, or a passkey signed and the policy has no RP ID or origins, the verdict is still `revoked` and adds `revocation_signature_unverified`. The check does not show whether the revoking key had been retired by then.

The answer is complete, and renews the bundle's freshness, only when all of these hold too: the checkpoint's time is not before the bundle checkpoint's, not more than 5 minutes ahead and at most `MaxRevocationAge` old; the consistency proof links the bundle checkpoint to it; every leaf in the answer was kept, and none has such a time; `revoking_key` comes only with a kept `grant.revoke`; and the `not_revoked` text matches exactly the subjects left unrevoked. Anything less adds `revocation_unverified`.

scopexd serves this answer at `POST /v1/revocation-status` (see [API.md](API.md)), and its `/v1/verify` builds the same answer in-process.

### CLI (`scopex bundle verify`, `scopex pdf verify`)

Both commands take the same verification flags. `--server-url` asks a scopexd server for the signed revocation status; the log key checks the answer. `--db` with `--log-key` signs a fresh status in-process, for the operator of the log. It exits 2 if the log has entries that no checkpoint covers; run `scopex log checkpoint` first. It also exits 2 if the log is behind the record of its last signed head beside the database (`<database>.head`). `--db` alone keeps the unsigned local lookup and yields `revocation_unverified`. Without any of them the result is `valid-with-warnings` with `revocation_unchecked` at best. `--witness-key` (repeatable) and `--witness-quorum` (default: every key given) require witness cosignatures on the bundle's checkpoint. `--require-user-verification` is on by default and refuses a passkey signature whose user verification flag is clear. `--dns-check` uses the system resolver and implies `--require-independent-identity`, which `scopex-mcp` keeps as a separate setting. `--activity` checks one activity.

Without `--json`, standard output holds the status alone. One line on standard error gives the reason codes and then names the checks that did not run. Exit 0 only for `valid`; `valid-with-warnings` exits 1.

## Changes of 23 December

Grant version 2, verdict version 4 and version 2 of the revocation query and answer. The bundle and the log leaves are unchanged. The sections above describe the present state.

- A grant names the log that may issue it (`log_origin`), and a verifier accepts it only from that log (`log_origin_mismatch`).
- Each signature covers its purpose, so a signature on a revocation or on a bare digest never counts for a version 2 grant.
- Plain `valid` needs a verified revocation status. `revocation_unchecked` was information and is now a warning.
- Revocation is looked up before the window, the daily hours, the target and the activity. `revoked` therefore wins over `expired`, `not-yet-valid` and `target-not-in-scope`.
- A `domain-control` level counts only when the verifier's own DNS check confirms it. Without that check the signer is treated as `idp-member`.
- A signing key that is missing from published DNS key records gives a warning (`key_not_in_dns`). A failed lookup has its own code (`identity_lookup_failed`).
- Signatures of members beside enough stronger signers no longer give a warning.
- The verifier can require witness cosignatures (`witness_quorum_unmet`) and says when it does not (`witness_unchecked`).
- A missing activity, exclusions below a queried URL, an unknown time zone and a revocation without a verifiable signature have reason codes.
- The tester proof names the verifier, the grant and the target. Version 1 proofs, which signed the nonce alone, are refused.
- A revocation answer proves the key that signed the revocation (`revoking_key`).

Grants, bundles and revocations made before this date keep verifying. A query or answer of the old revocation status is refused, so a verifier and the server it asks need the same release. `testdata/golden/v1/` holds examples that never change.

## Changes of 5 December

Verdict version 3. Grant, bundle and log leaves stayed at version 1.

- New statuses: `target-partially-excluded`, `activity-not-authorised` and `tester-unbound`. A missing tester proof gave `unverifiable` before.
- New verdict fields: `excluded_selectors`, `identity_basis`, `activities`, `constraints` and `activity`.
- Signed revocation status, the DNS check of signing keys and the breadth limit for targets.

## Go entry points

| Package | Contract |
|---|---|
| `canon` | `JSON`, `Marshal`, `Decode`, `Sum`, `Digest`. |
| `grant` | `New(draft, now)` for a new version 2 grant, `CheckIssuable` for the rules that bind only a new one, `DecodeDraft`, `Decode` for both versions, `Grant.Validate/Canonical/Digest/MatchTarget`, `Selector.Normalize`, `ParseSelector`, `ParseTarget`, `NormalizeDomains`, `Activities`, `ConstraintFlags`, `Location` for the built-in time zones, `Disguised`. A wrong field is a `*FieldError` with a stable reason word. |
| `sig` | `Envelope`, `ValidateSet`, `ValidatePublicKey`, `KeyFingerprint`, `Purpose` with `GrantPurpose(version)`, `Sign(keyID, private, purpose, digest)`, `Verify(envelope, public, purpose, digest, WebAuthnPolicy)`, `VerifyRevocation` (accepts the version 1 form too), `UserVerified`, `SignUpMessage`, `EnrolmentMessage`. `Sign` refuses the bare digest of version 1. The caller pairs envelope key ID and algorithm with an enrolment. |
| `tlog` | `Entry.Canonical`, `DecodeEntry`, `RevocationDigest`, `Append`, `Root`, `ProveInclusion/ProveConsistency`, `VerifyInclusion/VerifyConsistency`, `GenerateKey`, `NewCheckpoint`, `VerifyCheckpoint`, `Head`, `Extras`, `Augmenter`. Call augmentation after a storage callback returns. |
| `store` | `OpenSQLite(ctx, path, mode)` with `Existing` (refuses a missing file and a file that is not a Scopex database) or `Create`, `Lease(ctx, path)`, `Store.View/Update`, `Reader`, `Writer`. Take the lease before you append. Register organisations, add or revoke keys, and issue or revoke grants through the writer. A domain belongs to the first organisation that registered it. Save extra evidence against its exact signed checkpoint. Identity onboarding and the trust in published log keys are service concerns. |
| `logsign` | `New(origin, signerKey)`, `Signer.Append` (checks the saved head, runs the change, signs and saves), `Signer.Publish` (covers entries added without a checkpoint), `Signer.Fresh`, `HighWaterFor(database)`, `Audit`. The only code that signs checkpoints. |
| `bundle` | `Bundle.Canonical`, `Bundle.GrantDigest`, `Decode`, `DecodeWithDigest`, `MaxEvidenceBytes`. PDF/MCP should pass the original bundle bytes to verification. |
| `evidence` | `Build(ctx, store, grantID)`, `FromSnapshot(reader, grantID, checkpoint)`, `Status(reader, query, signer, now)`, `Revocations{Store, Signer, Now}`. Builds bundles and revocation status from a stored log, so that `bundle` and `verify` need no database driver. |
| `cosign` | `Policy{Keys, Require}` with `Verify` and `VerifyWitnesses`, `ParseKey`, `NewSigner`, `Signer.Sign`. Makes and checks witness cosignatures without a database. |
| `remote` | `New(origin)`, `Client.LookupRevocations`, `Client.Do`, `ParseOrigin`. Asks a `scopexd` server from outside: HTTPS or loopback HTTP, no redirects, bounded time and size. Its answers are data that the verifier has to check. |
| `verify` | `VerifyBytes(ctx, wire, target, at, Policy, *TesterProof)`, `Verify` for typed bundles, `Reasons`, `NewTesterNonce`, `TesterMessage(nonce, audience, grantDigest, target)`, `VerifyTesterProof`. Implement `RevocationStatusLookup` for signed live status (legacy unsigned `RevocationLookup` and `KeyRevocationLookup` only warn), `IdentityVerifier` for organisation evidence, `KeyIdentityVerifier` (`DNSIdentity`) for live key checks and `WitnessVerifier` (`cosign.Policy`) for cosignatures. |

`scopex <group> <command> -h` lists CLI flags. Log keys are signed-note strings and signer/tester key files use standard base64. Provide `--log-public-key` for bundle verification. The expected origin is the name of that key; an explicit `--origin` must equal it. An unusable log key file or a differing origin exits 2. Provide `--server-url` to ask a server for the signed revocation status, or `--db` to query a local log. With `--json`, verification emits a verdict and exits 0 for `valid`, 1 for other verdicts and 2 for invocation or I/O errors. `scripts/e2e.sh` gives a complete local invocation sequence.

References: [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html), [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html), [C2SP checkpoints](https://c2sp.org/tlog-checkpoint), [WebAuthn assertions](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).
