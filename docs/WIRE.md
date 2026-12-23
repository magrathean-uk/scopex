# Scopex wire and Go contract v1

The module is `github.com/magrathean-uk/scopex`. The packages below are internal to this module and shared by the CLI, service, PDF, MCP and anchoring code.

## Encoding

- Grants and public leaves use UTF-8 RFC 8785 JSON. Hash the complete canonical bytes with SHA-256. Pass exact grant bytes, including when extracting the grant member from a bundle. Bundle encoders emit canonical JSON.
- Byte strings, SHA-256 digests and proof hashes are padded standard base64. Checkpoint notes are JSON strings preserving the exact signed-note bytes. WebAuthn's inner challenge uses unpadded base64url.
- Timestamps use UTC RFC 3339, with fractional seconds when needed. Grant and daily windows are inclusive at the start and exclusive at the end. Tree sizes and leaf indices are exact integers. Leaf indices start at zero.
- Wire objects reject unknown or duplicate members. Optional members are omitted, except `port` in a selector (see below). Empty list fields are `[]`. Wire version fields are `v:1`. Public leaves inherit the log's v1 schema.

## Grant and signatures

| Object | Members |
|---|---|
| Grant | `v`, `grant_id`, `org_id`, `org_domains`, `tester`, `targets`, `exclusions`, `not_before`, `not_after`, `activities`, `constraints`, `contact`, `notes`, `salt`, `issued_at` |
| Tester | `name`, `public_key` (raw Ed25519) |
| Constraints | `flags`, optional `business_hours` with `timezone` (IANA), `start`, `end` (local HH:MM) |
| Signature | `key_id`, `alg`, `sig`, plus `authenticator_data` and `client_data_json` for WebAuthn |

`grant_id` is 16 random bytes in uppercase unpadded base32. `salt` is 32 random bytes. Limits include 500 Unicode scalar values in notes, 90 days per grant, 500 targets, 500 exclusions and 16 distinct signatures. Organisation and key identifiers have 1–128 ASCII letters, digits, dots, underscores or hyphens and begin with a letter or digit.

Activity enums are `recon`, `vuln-scan`, `exploit`, `social-engineering`, `physical`, `dos`, `credential-attacks`, `post-exploitation`. Constraint flags are `no-dos`, `no-data-exfil`, `business-hours-only`. The daily business-hours window applies every local calendar day. A caller checks the requested operation against the signed activities and non-time constraints. The verifier checks a requested activity against the signed list and `dos` against `no-dos`. It never checks `no-data-exfil`, which the caller must respect itself.

A target contains a `type`, the fields from the table and a `basis` of `org-domain` or `asserted`. Exclusions use the same selector without a basis.

| Type | Selector fields and matching |
|---|---|
| `domain` | `domain`, ASCII IDNA, lower case, no trailing dot. `*.` matches exactly one subdomain label. Matches a DNS hostname or the DNS host of a URL. |
| `url` | `scheme`, `host`, `port`, `path_prefix`. Scheme and effective port must agree. Path prefixes match whole segments. A default HTTP/HTTPS port is written as 0. |
| `cidr` | `cidr`, masked IPv4/IPv6 prefix. IPv4-mapped literals use IPv4 matching. Applies to IP literals and URL IP hosts. Basis is always `asserted`. |
| `cloud-account` | `provider`, `account_id`. Query spelling is `cloud-account:provider:id`. |
| `app` | `store`, `bundle_id`. Query spelling is `app:store:bundle-id`. |

`port` is present in every selector of every type, in targets and exclusions. It is 0 when it is the scheme's default or does not apply, so a `domain` or `cidr` selector is signed with `"port":0`. `testdata/golden/grant.json` shows it. A grant without the member is rejected as not canonical.

Targets have a breadth limit. A `cidr` target is at most an IPv4 `/16` or an IPv6 `/48`. A `domain` target (after removing `*.`) and the DNS host of a `url` target must be, or lie under, a registrable domain, so `*.com` and `co.uk` are refused. What counts as registrable depends on the public suffix list in the build. A grant with a wider target is `invalid` with `schema_invalid`. Exclusions have no breadth limit.

In targets, URL paths are case-sensitive and decoded once. Dot segments, encoded separators, repeated slashes, backslashes, semicolons and literal percent signs in paths are rejected. A trailing slash on a non-root selector prefix is removed. A queried dot segment is also rejected when spaces follow the dots (`..%20`). Use a concrete URL when testing a URL so path exclusions apply. Provider and store names are folded to lower case, and the account and bundle identifiers are case-sensitive. The mixed-script flag checks each decoded IDNA label.

Exclusion paths match more widely than target paths, so that another spelling of an excluded path stays excluded. For a URL with the same scheme, host and effective port, the comparison ignores letter case, trailing dots and spaces in each segment, and empty segments, and it resolves `.` and `..`. With `/admin` excluded, `/Admin`, `/admin.`, `//admin` and `/public/../admin` are excluded too. Such an ambiguous path never matches a target.

An `ed25519` signature covers the 32 digest bytes. A `webauthn` key is a deterministic CTAP2 COSE_Key for P-256 ES256 or Ed25519 EdDSA. Its assertion signs the authenticator data followed by SHA-256 of the original client data, with ES256 applying its usual SHA-256. The challenge is the grant digest. Caller policy pins the RP ID and permitted origins. User presence is required and ES256 signatures use strict low-S DER. Use `sig.CanonicalES256Signature` to normalise a browser's valid DER signature before publishing an envelope.

## Log

Every leaf contains `type` and `org_id`.

| Type | Additional members |
|---|---|
| `org.register` | `domains`, `method`, `level`, `evidence_digest` |
| `key.add` | `key_id`, `public_key`, `alg`, `assurance`, optional `role_title`, `added_at` |
| `key.revoke` | The `key.add` enrolment fields plus `revoked_at` |
| `grant.issue` | `grant_digest`, `signer_key_ids` (unique and sorted), `issued_at` |
| `grant.revoke` | `grant_digest`, `revoked_at`, `revocation_signature` |

Identity method/level pairs are `oidc-tenant/tenant`, `dns/domain-control` and `eseal/qualified`. Signer assurances are `idp-admin`, `idp-member` and `domain-control`. The public grant commitment is the digest of the salted grant. Revocation signatures use the digest of a canonical leaf-shaped intent containing `type:"grant.revoke"`, `org_id`, `grant_digest` and `revoked_at`.

The C2SP checkpoint is a signed note with origin, decimal size, padded base64 RFC 6962 root, and one `scopex-timestamp <UTC RFC3339>` extension. Authenticate the expected origin and Ed25519 note key independently of the bundle. Inclusion proofs have `index` and `hashes`. Consistency proofs have `from`, `to` and `hashes`. Paths are RFC 6962 ordered.

## Bundle and verdict

The bundle contains `v`, `grant`, `signatures`, `org`, `keys`, `grant_entry`, `checkpoint`, and optionally `cosignatures`, `timestamp_proof`, `identity_evidence`. Each proved entry is `{entry,proof}`. Each member of `keys` has `enrolment` and optionally `revocation`, both proved entries. Cosignatures are opaque byte strings in a list. The timestamp proof and identity evidence are opaque byte strings. Supplied identity evidence must match the registration commitment. Pass an `IdentityVerifier` to check provider or domain evidence and obtain `identity_evidence_verified:true`.

The verdict contains `v`, `status`, `reason_codes`, `targets` (zero-based `index`, `basis`, `matched`), optional `organisation_assurance` (the operator's statement), `signer_assurance` (`key_id`, `level`, optional `revoked_at`), `identity_evidence_verified`, optional `checkpoint_age_seconds`, `tester_bound` and optional `untrusted_text`. The latter carries `tester_name`, `contact` and `notes` as data. Status and reason constants are exported from `verify`. Store admission rejects a retired key for new issuance. A proved revocation at or before issuance invalidates the grant, as does a revocation leaf preceding the issuance leaf. An authenticated later revocation is reported.

An append-only inclusion proof authenticates a present revocation and cannot establish its absence. Use the live lookup interfaces for current status. Offline verdicts include checkpoint age and `revocation_unchecked`, with a default freshness limit of 24 hours. The default requires one signer key, with `idp-member` giving a warning. `MinimumSigners` counts distinct signer keys, not people: one person with two enrolled keys counts twice. The caller generates, retains and consumes each tester nonce independently of the returned signature.

## Changes of 5 December

Changes made after a security review of the first version. Grant, bundle and log leaf wire versions are unchanged (`v:1`). The verdict is now `v:3`.

Code inside this module compares `v` with `verify.VerdictVersion`, never a literal. The package is internal, so every other consumer pins the version it was written for, now 3. It must deny on any other version and on any status or reason code that it does not know. `testdata/golden/verdict.json` is an example.

### Verdict fields

| Member | Meaning |
|---|---|
| `excluded_selectors` | Optional. Exclusions that overlap a host-level query; present with status `target-partially-excluded`. |
| `identity_basis` | `dns-verified` (every signing key listed in live DNS under a logged domain that covers the matched target, see [DNS identity](#dns-identity)), `evidence-verified` (caller's `IdentityVerifier` accepted the organisation evidence), `operator-attested` (only the log operator vouches). Present once signatures and log binding are authenticated, as are `activities`, `constraints` and `untrusted_text`, also when a later check refuses the grant. |
| `activities` | The grant's signed activities. |
| `constraints` | The grant's signed constraints (`flags`, optional `business_hours`). |
| `activity` | Optional. The requested activity, echoed when it is a known enum value. |

### Statuses

| Status | Meaning |
|---|---|
| `valid` | Every check passed. The only status that authorises on its own. |
| `valid-with-warnings` | A signed, in-date grant with a named weakness. |
| `invalid` | The bundle, a signature, a log proof or a signer fails, or the caller's signer policy is not met. |
| `expired` | The grant's window has ended. |
| `not-yet-valid` | The window has not started, or the time is outside the daily hours. |
| `revoked` | The grant is revoked. |
| `target-not-in-scope` | The target is malformed, excluded or not covered. |
| `target-partially-excluded` | The target is covered, but a URL exclusion applies to part of it. New on 5 December. |
| `activity-not-authorised` | The requested activity is unknown, not granted or forbidden. New on 5 December. |
| `tester-unbound` | The policy requires a tester proof and none was supplied. New on 5 December. |
| `unverifiable` | The verifier lacks a setting, a usable time or a fresh enough answer to decide. |

A consumer must not act on `valid-with-warnings` unless its operator has explicitly accepted each warning reason present. `check_target` in scopex-mcp reports `in_scope: false` for it, with one exception: with `--accept-asserted` it can be in scope if its only warning is `target_basis_asserted`. Every other status denies. `valid` covers only the activity echoed in `activity`: without that member, no activity was checked. It can carry informational reason codes.

### Reason codes

The verifier runs its checks in the order of this table and stops at the first one that settles the status. A warning sets `valid-with-warnings` and an informational code leaves the status alone. Both stay in the list when a later check refuses the grant.

| Code | Status effect |
|---|---|
| `schema_invalid` | `invalid`: the bundle or grant is malformed, not canonical or beyond a limit. |
| `policy_invalid` | `unverifiable`: the caller's policy or time is unusable, or a signature is a passkey signature and the policy has no RP ID or no permitted origin. |
| `signature_invalid` | `invalid`: a signature does not verify, or has no matching key in the bundle. |
| `log_trust_missing` | `unverifiable`: the policy has no log origin or no log key. |
| `checkpoint_invalid` | `invalid`: the checkpoint is not signed by the pinned log key for the pinned origin. |
| `log_proof_invalid` | `invalid`: an entry is not proved to be in the log. |
| `log_binding_invalid` | `invalid`: the entries are in the log but do not belong to this grant, its organisation or its signers, or stand in the wrong order. Duplicate or unmatched signer keys give this code before the signatures are checked. A signer key whose log entries do not fit gives it only after the identity evidence check. |
| `identity_evidence_invalid` | `invalid` when the evidence differs from the logged commitment, `unverifiable` when the caller's `IdentityVerifier` refuses it. |
| `identity_evidence_unverified` | Informational: the policy has no `IdentityVerifier`. |
| `key_not_yet_enrolled` | `invalid`: a signer key was added after the grant was issued. |
| `domain_control_unverified` | Informational, with the signer reported as `idp-member` (so `signer_member_assurance` and `RequireStrongSigners` follow): a `domain-control` key failed the live DNS check. |
| `key_revoked_at_issuance` | `invalid`: a signer key was revoked at or before issuance. A signed revocation status can also give this later, in the revocation check. |
| `key_revoked_after_issuance` | `valid-with-warnings`: a signer key was retired after the grant was issued. A signed revocation status can also give this later. |
| `identity_operator_attested` | Informational with default policy; `valid-with-warnings` when `RequireIndependentIdentity` is set. |
| `signer_count_insufficient` | `invalid`: fewer distinct signer keys than `MinimumSigners`. |
| `signer_assurance_insufficient` | `invalid`: `RequireStrongSigners` is set and too few keys are above `idp-member`. |
| `signer_member_assurance` | `valid-with-warnings`: a signer key has only `idp-member` assurance. |
| `window_not_started` | `not-yet-valid`: before `not_before` or `issued_at`. |
| `window_ended` | `expired`: at or after `not_after`. |
| `outside_business_hours` | `not-yet-valid`: outside the daily hours. This is also the answer when no permitted hour is left before `not_after`, so do not wait on it without comparing the two. |
| `target_invalid` | `target-not-in-scope`: the query is malformed or ambiguous. |
| `mixed_script_hostname` | `valid-with-warnings`: a label of the queried hostname mixes writing scripts. |
| `target_excluded` | `target-not-in-scope`: an exclusion covers the target. |
| `target_unmatched` | `target-not-in-scope`: no target in the grant covers it. |
| `target_basis_asserted` | `valid-with-warnings`: the matched target is not under a logged organisation domain, or the grant itself labels it `asserted` (always for CIDR, private and special-purpose ranges). |
| `target_partially_excluded` | `target-partially-excluded`: a bare host, IP or domain query overlaps a URL exclusion. A query names one host, address or URL, so check a range address by address. |
| `activity_invalid` | `activity-not-authorised`: the requested activity is not a known enum value. |
| `activity_not_listed` | `activity-not-authorised`: the requested activity is not in the grant. |
| `activity_forbidden_by_constraint` | `activity-not-authorised`: a constraint flag forbids it (`dos` with `no-dos`). |
| `checkpoint_from_future` | `unverifiable`: the bundle checkpoint is more than 5 minutes ahead of the verifier's time. |
| `revocation_unchecked` | Informational: the policy has no revocation source. |
| `revocation_unverified` | `valid-with-warnings` at most: a revocation answer was unsigned (legacy `RevocationLookup`/`KeyRevocationLookup`), failed verification, was stale, or the signed lookup failed. The 24 hour bundle checkpoint limit still applies. The legacy key lookup gives this earlier, with the signer keys. |
| `revocation_lookup_failed` | `unverifiable`: a legacy unsigned lookup failed. The legacy key lookup gives this earlier, with the signer keys. |
| `grant_revoked` | `revoked`: a revocation of the grant is proved, or reported by a legacy unsigned lookup. |
| `checkpoint_stale` | `unverifiable`: the bundle checkpoint is older than `MaxCheckpointAge` (default 24 hours) and no verified revocation answer renews it. |
| `tester_proof_invalid` | `invalid`: the supplied tester proof fails. |
| `tester_proof_required` | `tester-unbound` (`unverifiable` before 5 December): `RequireTester` is set and no tester proof was supplied. |
| `tester_unbound` | Informational: no tester proof was supplied and the policy does not require one. |

### Policy fields (`verify.Policy`)

| Field | Default and effect |
|---|---|
| `RevocationStatus RevocationStatusLookup` | Nil. When set, takes precedence over the legacy unsigned lookups. A verified answer renews freshness; anything else adds `revocation_unverified`. |
| `MaxRevocationAge time.Duration` | Zero means 10 minutes (`DefaultMaxRevocationAge`). Maximum age of the status checkpoint. |
| `KeyIdentity KeyIdentityVerifier` | Nil (no DNS check, `identity_basis` cannot be `dns-verified`). Use `verify.DNSIdentity{Resolver, Timeout}`. |
| `RequireIndependentIdentity bool` | False. True makes `operator-attested` give `valid-with-warnings`. |
| `Activity grant.Activity` | Empty skips the check. Set it from the caller's requested activity (MCP `activity` input). |
| `RequireTester bool` | Unchanged meaning; the failure status is now `tester-unbound`. |

`Revocations` and `KeyRevocations` remain for local unsigned sources: `scopex bundle verify --db` without `--log-key`, and `scopex pdf verify --db`. scopex-mcp with a server URL uses signed status only. They can deny but never support plain `valid`.

### DNS identity

`verify.DNSIdentity` looks up `_scopex.<org domain>.` TXT through the injected `TXTResolver` (`*net.Resolver` satisfies it) under one timeout (default 3 seconds, `DefaultDNSTimeout`). A key is accepted when a record value, after trimming spaces, is `scopex-key=<padded base64 sig.KeyFingerprint>`; several records are allowed, and a bare base64 fingerprint (the enrolment format in API.md) is also accepted. Lookup errors and timeouts mean not listed.

The check follows the target. When the query matches a target with basis `org-domain`, only the logged domains that cover every such match are asked, and `dns-verified` and a kept `domain-control` level depend on the keys listed there. A key listed only under another domain of the organisation does not count. When no `org-domain` target matches, all logged domains are asked, and the result is never `dns-verified` if the organisation has more than one.

### Signed revocation status

Types in `verify`: `RevocationQuery`, `RevocationStatus`, `RevocationStatusLookup` (method `LookupRevocations(ctx, RevocationQuery) (RevocationStatus, error)`), `RevocationStatusFunc`, `DecodeRevocationQuery`, `DecodeRevocationStatus` (strict, canonical, at most 256 KiB), `StoreRevocations{Store, LogOrigin, LogSignerKey, Now}` and `RevocationsFromSnapshot(reader, query, origin, signerKey, now)` for in-process answers.

Query: `v` (1), `org_id`, `grant_digest`, `signer_key_ids` (the grant's sorted signer IDs, all of them), `from` (the bundle checkpoint's tree size).

```json
{"from":5,"grant_digest":"q9B...=","org_id":"demo","signer_key_ids":["key-1"],"v":1}
```

Response: `v` (1), `checkpoint` (a signed note from the log key, current tree size), `consistency` (`from` = query `from`, `to` = checkpoint size, `hashes`), `revocations` (always a list: proved `grant.revoke` and `key.revoke` leaves for the queried subjects, each `{entry,proof}` with inclusion under `checkpoint`), and `not_revoked` when any queried subject has no revocation. `not_revoked` is a signed note by the same log key whose text is the RFC 8785 JSON below plus a newline:

```json
{"checkpoint_digest":"<base64 SHA-256 of the exact checkpoint string>","grant_digest":"<only if the grant is not revoked>","key_ids":["<unrevoked queried keys>"],"org_id":"demo","tree_size":7,"type":"scopex.revocation.not-revoked","v":1}
```

```json
{"checkpoint":"scopex\n7\nfV1...=\nscopex-timestamp 2026-12-05T12:30:00Z\n\n— scopex Az3...=\n","consistency":{"from":5,"hashes":["..."],"to":7},"not_revoked":"{\"checkpoint_digest\":\"...\",\"grant_digest\":\"q9B...=\",\"key_ids\":[\"key-1\"],\"org_id\":\"demo\",\"tree_size\":7,\"type\":\"scopex.revocation.not-revoked\",\"v\":1}\n\n— scopex Az3...=\n","revocations":[],"v":1}
```

The verifier first authenticates the checkpoint under the pinned origin and key. It then keeps every revocation leaf that proves inclusion under that checkpoint, belongs to the queried subjects and is not dated after the checkpoint. A `grant.revoke` leaf must not be dated before the grant's `issued_at`. A `key.revoke` leaf must follow the key's enrolment and agree with any revocation in the bundle.

A kept revocation always applies, because a revocation is permanent. A kept `grant.revoke` gives `revoked` even if the checkpoint is stale or too far ahead, if the rest of the answer is incomplete, if its time is after the verifier's own clock, or if the leaf stands before the bundle's `grant.issue` leaf: logging a revoked grant again does not bring it back. Only the legacy unsigned lookup compares the revocation time with the time of the question.

The answer is complete, and renews the bundle's freshness, only when all of these hold too: the checkpoint's time is not before the bundle checkpoint's, not more than 5 minutes ahead and at most `MaxRevocationAge` old; the consistency proof links the bundle checkpoint to it; every leaf in the answer was kept; and the `not_revoked` text matches exactly the subjects left unrevoked. Anything less adds `revocation_unverified`.

scopexd serves this answer at `POST /v1/revocation-status` (see [API.md](API.md)), and its `/v1/verify` builds the same answer in-process.

### CLI (`scopex bundle verify`)

New flags: `--log-key` (with `--db`, sign a fresh status in-process), `--dns-check` (system resolver; implies `--require-independent-identity`, which `scopex-mcp` keeps as a separate setting), `--require-independent-identity`, `--activity`. `--db` alone keeps the unsigned local lookup and yields `revocation_unverified`. Exit 0 only for `valid`; `valid-with-warnings` exits 1.

## Go entry points

| Package | Contract |
|---|---|
| `canon` | `JSON`, `Marshal`, `Decode`, `Sum`, `Digest`. |
| `grant` | `New(draft, now)`, `DecodeDraft`, `Decode`, `Grant.Validate/Canonical/Digest/Match`, `Selector.Normalize`, `ParseSelector`, `ParseTarget`, `NormalizeDomains`. |
| `sig` | `Envelope`, `ValidateSet`, `ValidatePublicKey`, `Sign(keyID, private, digest)`, `Verify(envelope, public, digest, WebAuthnPolicy)`. The caller pairs envelope key ID and algorithm with an enrolment. |
| `tlog` | `Entry.Canonical`, `DecodeEntry`, `RevocationDigest`, `Append`, `Root`, `ProveInclusion/ProveConsistency`, `VerifyInclusion/VerifyConsistency`, `GenerateKey`, `NewCheckpoint`, `VerifyCheckpoint`, `Head`, `Extras`, `Augmenter`. Call augmentation after a storage callback returns. |
| `store` | `OpenSQLite(ctx, path)`, `Store.View/Update`, `Reader`, `Writer`. Register organisations, add or revoke keys, and issue or revoke grants through the writer. Sign and save a checkpoint from the same write snapshot. Save extra evidence against its exact signed checkpoint. Identity onboarding, clock selection and the trust in published log keys are service concerns. |
| `bundle` | `Build(ctx, store, grantID)`, `FromSnapshot(reader, grantID, checkpoint)`, `Bundle.Canonical`, `Decode`. PDF/MCP should pass the original bundle bytes to verification. |
| `verify` | `VerifyBytes(ctx, wire, target, at, Policy, *TesterProof)`, `Verify` for typed bundles, `NewTesterNonce`, `TesterMessage`, `VerifyTesterProof`. Implement `RevocationStatusLookup` for signed live status (legacy unsigned `RevocationLookup` and `KeyRevocationLookup` only warn), `IdentityVerifier` for organisation evidence and `KeyIdentityVerifier` (`DNSIdentity`) for live key checks. |

`scopex <group> <command> -h` lists CLI flags. Log keys are signed-note strings and signer/tester key files use standard base64. Provide `--log-public-key` for bundle verification. The expected origin is the name of that key; an explicit `--origin` must equal it. An unusable log key file or a differing origin exits 2. Provide `--db` to query live revocations locally. With `--json`, verification emits a verdict and exits 0 for `valid`, 1 for other verdicts and 2 for invocation or I/O errors. `scripts/e2e.sh` gives a complete local invocation sequence.

References: [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html), [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html), [C2SP checkpoints](https://c2sp.org/tlog-checkpoint), [WebAuthn assertions](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).
