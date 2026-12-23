# Scopex wire and Go contract v1

The module is `github.com/magrathean-uk/scopex`. The packages below are internal to this module and shared by the CLI, service, PDF, MCP and anchoring code.

## Encoding

- Grants and public leaves use UTF-8 RFC 8785 JSON. Hash the complete canonical bytes with SHA-256. Pass exact grant bytes, including when extracting the grant member from a bundle. Bundle encoders emit canonical JSON.
- Byte strings, SHA-256 digests and proof hashes are padded standard base64. Checkpoint notes are JSON strings preserving the exact signed-note bytes. WebAuthn's inner challenge uses unpadded base64url.
- Timestamps use UTC RFC 3339, with fractional seconds when needed. Grant and daily windows are inclusive at the start and exclusive at the end. Tree sizes and leaf indices are exact integers. Leaf indices start at zero.
- Wire objects reject unknown or duplicate members. Optional members are omitted. The `port` of a selector is not optional: it is always present. Empty list fields are `[]`. Wire version fields are `v:1`. Public leaves inherit the log's v1 schema.

## Grant and signatures

| Object | Members |
|---|---|
| Grant | `v`, `grant_id`, `org_id`, `org_domains`, `tester`, `targets`, `exclusions`, `not_before`, `not_after`, `activities`, `constraints`, `contact`, `notes`, `salt`, `issued_at` |
| Tester | `name`, `public_key` (raw Ed25519) |
| Constraints | `flags`, optional `business_hours` with `timezone` (IANA), `start`, `end` (local HH:MM) |
| Signature | `key_id`, `alg`, `sig`, plus `authenticator_data` and `client_data_json` for WebAuthn |

`grant_id` is 16 random bytes in uppercase unpadded base32. `salt` is 32 random bytes. Limits include 500 Unicode scalar values in notes, 90 days per grant, 500 targets, 500 exclusions and 16 distinct signatures. Organisation and key identifiers have 1–128 ASCII letters, digits, dots, underscores or hyphens and begin with a letter or digit.

Activity enums are `recon`, `vuln-scan`, `exploit`, `social-engineering`, `physical`, `dos`, `credential-attacks`, `post-exploitation`. Constraint flags are `no-dos`, `no-data-exfil`, `business-hours-only`. The daily business-hours window applies every local calendar day. A caller checks the requested operation against the signed activities and non-time constraints.

A target contains a `type`, the fields from the table and a `basis` of `org-domain` or `asserted`. Exclusions use the same selector without a basis.

Every selector of every type also contains `port`. It is `0` for a `url` selector on the default port of its scheme, and for every other type, for example `{"basis":"asserted","cidr":"192.0.2.0/24","port":0,"type":"cidr"}`. These bytes are signed, so a grant that omits `port` is rejected as not canonical. `testdata/golden/grant.json` is a complete example.

| Type | Selector fields and matching |
|---|---|
| `domain` | `domain`, ASCII IDNA, lower case, no trailing dot. `*.` matches exactly one subdomain label. Matches a DNS hostname or the DNS host of a URL. |
| `url` | `scheme`, `host`, `port`, `path_prefix`. Scheme and effective port must agree. Path prefixes match whole segments. Default HTTP/HTTPS ports are written as `0`. |
| `cidr` | `cidr`, masked IPv4/IPv6 prefix. IPv4-mapped literals use IPv4 matching. Applies to IP literals and URL IP hosts. Basis is always `asserted`. |
| `cloud-account` | `provider`, `account_id`. Query spelling is `cloud-account:provider:id`. |
| `app` | `store`, `bundle_id`. Query spelling is `app:store:bundle-id`. |

URL paths are case-sensitive and decoded once. Dot segments, encoded separators, repeated slashes, backslashes, semicolons and literal percent signs in paths are rejected. A trailing slash on a non-root selector prefix is removed. Use a concrete URL when testing a URL so path exclusions apply. Provider and store names are folded to lower case, and the account and bundle identifiers are case-sensitive. The mixed-script flag checks each decoded IDNA label.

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

The verdict contains `v`, `status`, `reason_codes`, `targets` (zero-based `index`, `basis`, `matched`), optional `organisation_assurance`, `signer_assurance` (`key_id`, `level`, optional `revoked_at`), `identity_evidence_verified`, optional `checkpoint_age_seconds`, `tester_bound` and optional `untrusted_text`. The latter carries `tester_name`, `contact` and `notes` as data. Status and reason constants are exported from `verify`. Store admission rejects a retired key for new issuance. A proved revocation at or before issuance invalidates the grant, as does a revocation leaf preceding the issuance leaf. An authenticated later revocation is reported.

An append-only inclusion proof authenticates a present revocation and cannot establish its absence. Use the live lookup interfaces for current status. Offline verdicts include checkpoint age and `revocation_unchecked`, with a default freshness limit of 24 hours. The default requires one distinct signer, with `idp-member` giving a warning. The caller generates, retains and consumes each tester nonce independently of the returned signature.

## Changes of 5 December

Changes made after a security review of the first version. Grant, bundle and log leaf wire versions are unchanged (`v:1`). The verdict is now `v:3`; consumers compare `v` with `verify.VerdictVersion`, never a literal.

### Verdict fields

| Member | Meaning |
|---|---|
| `excluded_selectors` | Optional. Exclusions that overlap a host-level query; present with status `target-partially-excluded`. |
| `identity_basis` | `dns-verified` (every signing key listed in live DNS), `evidence-verified` (caller's `IdentityVerifier` accepted the organisation evidence), `operator-attested` (only the log operator vouches). Present once signatures and log binding are authenticated. |
| `activities` | The grant's signed activities. |
| `constraints` | The grant's signed constraints (`flags`, optional `business_hours`). |
| `activity` | Optional. The requested activity, echoed when it is a known enum value. |

### Statuses

New non-valid statuses: `target-partially-excluded`, `activity-not-authorised`, `tester-unbound`. Only `valid` authorises on its own. `valid-with-warnings` is a signed, in-date grant with a named weakness: a consumer must not act on it unless its operator has explicitly accepted each warning reason present (scopex-mcp reports `in_scope: false`). Every other status denies.

### Reason codes

| Code | Status effect |
|---|---|
| `target_partially_excluded` | `target-partially-excluded`: a bare host, IP, domain or CIDR query overlaps a URL exclusion. |
| `target_basis_asserted` | `valid-with-warnings`: the matched target is not under a logged organisation domain (always for CIDR, private and special-purpose ranges). |
| `key_revoked_after_issuance` | `valid-with-warnings`: a signer key was retired after the grant was issued. |
| `revocation_unverified` | `valid-with-warnings` at most: a revocation answer was unsigned (legacy `RevocationLookup`/`KeyRevocationLookup`), failed verification, was stale, or the lookup failed. The 24 hour bundle checkpoint limit still applies. |
| `domain_control_unverified` | Informational, with the signer reported as `idp-member` (so `signer_member_assurance` and `RequireStrongSigners` follow): a `domain-control` key failed the live DNS check. |
| `identity_operator_attested` | Informational with default policy; `valid-with-warnings` when `RequireIndependentIdentity` is set. |
| `activity_not_listed` | `activity-not-authorised`: the requested activity is not in the grant. |
| `activity_forbidden_by_constraint` | `activity-not-authorised`: a constraint flag forbids it (`dos` with `no-dos`). |
| `activity_invalid` | `activity-not-authorised`: the requested activity is not a known enum value. |
| `tester_proof_required` | Now `tester-unbound` (was `unverifiable`) when `RequireTester` is set and no tester proof was supplied. A supplied proof that fails stays `invalid` with `tester_proof_invalid`. |

### Policy fields (`verify.Policy`)

| Field | Default and effect |
|---|---|
| `RevocationStatus RevocationStatusLookup` | Nil. When set, takes precedence over the legacy unsigned lookups. A verified answer renews freshness; anything else adds `revocation_unverified`. |
| `MaxRevocationAge time.Duration` | Zero means 10 minutes (`DefaultMaxRevocationAge`). Maximum age of the status checkpoint. |
| `KeyIdentity KeyIdentityVerifier` | Nil (no DNS check, `identity_basis` cannot be `dns-verified`). Use `verify.DNSIdentity{Resolver, Timeout}`. |
| `RequireIndependentIdentity bool` | False. True makes `operator-attested` give `valid-with-warnings`. |
| `Activity grant.Activity` | Empty skips the check. Set it from the caller's requested activity (MCP `activity` input). |
| `RequireTester bool` | Unchanged meaning; the failure status is now `tester-unbound`. |

`Revocations` and `KeyRevocations` remain for local unsigned sources (CLI `--db` without `--log-key`, scopex-mcp until it moves to signed status). They can deny but never support plain `valid`.

### DNS identity

`verify.DNSIdentity` looks up `_scopex.<org domain>.` TXT for each logged organisation domain through the injected `TXTResolver` (`*net.Resolver` satisfies it) under one timeout (default 3 seconds, `DefaultDNSTimeout`). A key is accepted when a record value, after trimming spaces, is `scopex-key=<padded base64 sig.KeyFingerprint>`; several records are allowed, and a bare base64 fingerprint (the enrolment format in API.md) is also accepted. Lookup errors and timeouts mean not listed.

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

The verifier accepts an answer only when: the checkpoint verifies under the pinned origin and key; its time is not before the bundle checkpoint's, not more than 5 minutes ahead, and at most `MaxRevocationAge` old; the consistency proof links the bundle checkpoint to it; every revocation leaf proves inclusion, belongs to the queried subjects, follows the issuance (grant) or enrolment (key) leaf and agrees with any revocation in the bundle; and the `not_revoked` text matches exactly the subjects left unrevoked. Authenticated revocations always apply, even from an incomplete answer. Server endpoint suggestion for the next worker: `POST /v1/revocation-status` taking the query and returning the response, built with `RevocationsFromSnapshot` and the log signing key inside one read transaction. `/v1/verify` already does this in-process.

### CLI (`scopex bundle verify`)

New flags: `--log-key` (with `--db`, sign a fresh status in-process), `--dns-check` (system resolver), `--require-independent-identity`, `--activity`. `--db` alone keeps the unsigned local lookup and yields `revocation_unverified`. Exit 0 only for `valid`; `valid-with-warnings` exits 1.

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
