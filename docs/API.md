# Scopex HTTP API v1

`scopexd` serves JSON over HTTP to an HTTPS reverse proxy. `docs/WIRE.md` defines the signed grant, signature, log, bundle and verdict formats. Byte strings use padded standard base64 in JSON unless specified otherwise. Timestamps use UTC RFC 3339. Grant downloads and successful final-signature responses can be passed directly to the corresponding `scopex` CLI commands.

## Running scopexd

Generate a separate operational log key. Start one scopexd process for its SQLite database. The database contains the public log, private identity evidence, account and draft state, and audit trail. The adjacent `.scopexd-lease` file prevents concurrent scopexd processes using the same database. Use a private writable state directory and back up SQLite with its supported backup mechanism. A backup restored over a newer log forks it: the log then signs different entries at positions it has already published, and monitors, witnesses and verifiers that saw the newer checkpoints report an inconsistent log. Restore only the latest state, and never one that is older than a published checkpoint. The log signing key is provisioned separately. Signer and tester private keys stay with their holders.

```sh
scopex keygen log --origin scopex.example.test --private log.key --public log.pub
SCOPEXD_LOG_KEY_FILE="$PWD/log.key" scopexd -config deploy/config.example.json
```

Set the OIDC client IDs and secrets before starting with the example config. Register the exact callback `<public_origin>/v1/login/<provider-name>/callback` with each enabled IdP. The public origin is the canonical HTTPS browser origin without a trailing slash or an explicit default port. The WebAuthn RP ID is that origin's hostname. Keep the HTTP listener private to the reverse proxy. If the proxy is trusted in `trusted_proxies`, have it overwrite `X-Real-IP` with the peer's address. The service uses the immediate peer's address otherwise. Configure rate limits for the expected proxy and client traffic. Serve the application from the root of the HTTPS origin.

The daemon serves anonymous liveness at `GET /healthz` and checks the state database and signed Merkle head at `GET /readyz`. It drains existing HTTP requests on SIGTERM or SIGINT. JSON logs contain generated request IDs, route templates, response status and duration. A `500` adds the route as `operation`, the Go error type and whether the request had reached its deadline or was cancelled; a recovered panic adds the type of its value and the stack; a failed `/readyz` names the check (`state_database`, `log_head` or `log_head_mismatch`). Error texts are never logged. Configure the proxy's own logging to omit query strings, headers and bodies so it does not retain credentials or OIDC callback parameters.

Use `deploy/Dockerfile` from the repository root with a private `/data` volume writable by UID 65532 and a read-only private log key. The example unit uses `/var/lib/scopexd` for state and the systemd credential directory for the log key. Install `deploy/config.example.json` as the unit's config and use its optional environment file for provider credentials. Both deployment examples expect a separate HTTPS proxy.

### Configuration

The daemon reads `-config` or `SCOPEXD_CONFIG`. Variables in the table override fields in the JSON file. An explicitly empty variable also overrides the file. `SCOPEXD_PROVIDERS` replaces all providers of the file, and an empty value or `{}` means no providers. The config and log key must be regular files. On Unix, files containing inline client secrets and the log key require private file permissions.

| File field | Environment variable | Default |
|---|---|---|
| `listen` | `SCOPEXD_LISTEN` | `127.0.0.1:8080` |
| `public_origin` | `SCOPEXD_PUBLIC_ORIGIN` | Required |
| `rp_id` | `SCOPEXD_RP_ID` | Public hostname |
| `database` | `SCOPEXD_DATABASE` | `scopexd.sqlite` |
| `log_origin` | `SCOPEXD_LOG_ORIGIN` | `scopex` |
| `log_key_file` | `SCOPEXD_LOG_KEY_FILE` | Required |
| `trusted_proxies` | `SCOPEXD_TRUSTED_PROXIES` (comma-separated CIDRs) | Empty |
| `ip_per_minute` | `SCOPEXD_IP_PER_MINUTE` | 120 |
| `account_per_minute` | `SCOPEXD_ACCOUNT_PER_MINUTE` | 60 |
| `max_request_bytes` | `SCOPEXD_MAX_REQUEST_BYTES` | 2 MiB |
| `providers` | `SCOPEXD_PROVIDERS` (JSON object) | Empty |
| `allow_test_oidc` | `SCOPEXD_ALLOW_TEST_OIDC` | False |
| `login_key_file` | `SCOPEXD_LOGIN_KEY_FILE` | Empty: a random key per process start |
| `anchoring` | None | Off |

`login_key_file` holds the standard base64 of 32 random bytes and must be private. It encrypts the OIDC login cookie with AES-256-GCM. Without it each start uses a new random key, so sign-ins in progress across a restart must start again.

`anchoring` is an object; both parts are off unless listed. `witnesses` is a list of `{url, key}` (C2SP witness URL prefix, HTTPS or loopback HTTP, and its pinned verifier key) with `witness_quorum` (default all). After every committed log write scopexd submits the latest checkpoint and saves verified cosignatures in the checkpoint's `extras`. `calendars` lists OpenTimestamps calendar URLs (`calendar_aliases` optional); scopexd then runs the anchorer every `interval_seconds` (default 600), upgrading pending proofs through the Esplora-compatible `bitcoin_explorer` (default `https://mempool.space/api`). `progress_file` (default `<database>.anchor-progress`) pins the checkpoint in flight. Failures are logged and retried; they never block issuance or revocation. Bundles served afterwards carry the cosignatures and timestamp proof saved for their checkpoint.

Providers have `kind`, `client_id` and `client_secret`. `SCOPEXD_GOOGLE_CLIENT_ID`, `SCOPEXD_GOOGLE_CLIENT_SECRET`, `SCOPEXD_ENTRA_CLIENT_ID` and `SCOPEXD_ENTRA_CLIENT_SECRET` override credentials for entries named `google` and `entra`, and add the entry if it is missing: unset them as well to switch a provider off. Keep provider entry names stable because they form part of the organisation namespace. The generic adapter is restricted to loopback tests with `allow_test_oidc`, a loopback listener and public origin, and loopback `issuer`, `authorization_endpoint`, `token_endpoint` and `jwks_uri`. The fake provider must supply the signed `tenant`, `domain`, `email`, `email_verified` and optional `admin` claims.

Sign-in requests `openid email` from Google and `openid email profile` from Entra, and always asks the provider for an account choice (`prompt=select_account`). Google Workspace uses the signed `hd` claim and a verified email. `google_admin: true` adds the Directory API read-only user scope and checks the signed-in account for administrator status. Entra uses the organisational authority and the tenant ID, verifies the signing key's issuer, refuses personal accounts and requires an attested domain. Configure the Entra app to emit `email`, `upn`, `xms_edov`, `wids` and, where available, `acct` as ID token claims. A true `xms_edov` attests the email domain, which must match the UPN domain. `entra_graph: true` requests delegated Graph `User.Read`. If Graph can return verified domains for the exact tenant, its result must include the UPN domain. When delegated permissions are insufficient, signed domain-owner evidence is required. The administrator roles accepted are Global Administrator and Security Administrator. [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect), [Google Directory users.get](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/get), [Entra issuer and signing key validation](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-the-issuer), [Entra claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference), [Graph verified domains](https://learn.microsoft.com/en-us/graph/api/organization-get?view=graph-rest-1.0)

The first successful login reserves its verified domain for the provider tenant. That domain cannot be changed later, so a new organisation is not registered under an initial `onmicrosoft.com` domain: the callback answers `403 company_domain_required`, and an account on the organisation's own domain has to sign in first. Additional users of that tenant may sign in for the registered domain. Repeat registration of that domain from a different tenant or provider is refused. The stored evidence is the original validated ID token. Only its digest is published. Exported bundles omit the optional raw ID token. RS256 is the ID token allow-list. The server pins provider endpoints, uses a bounded JWKS cache, and attempts a throttled refresh when the key ID or signature no longer matches.

## Authentication and responses

- With an organisation session, send its Secure, HttpOnly, SameSite=Lax cookie. Use `GET /v1/session` to obtain `csrf_token`. For mutations send `X-CSRF-Token` and, when supplied by the browser, the configured `Origin`. Sessions expire after eight hours. The state database stores them by the SHA-256 of the cookie secret, so they survive restarts; logout deletes them. A principal keeps its 32 newest sessions.
- On tester routes send `Authorization: Bearer <token>`. Owner routes accept this header or an organisation session. Authorisation is scoped to the tester account ID or organisation ID. For other tenants' private objects the response is `404`.
- JSON requests with a body use `Content-Type: application/json`. Unknown and duplicate fields are refused. Errors carry `error` and `request_id`, with `X-Request-ID` also on the response. Auth failures, policy conflicts, rate limits and oversized requests use the corresponding HTTP status. `429` includes `Retry-After`. The account limit counts per tester or signed-in member; checks made with a presenter token count against that token alone.
- Only the public log and organisation record GET routes permit shared caching. Other responses use `Cache-Control: no-store`.

## Sessions, keys and testers

| Method and path | Auth | Input and response |
|---|---|---|
| `GET /v1/providers` | Anonymous | Configured provider names |
| `GET /v1/login/{provider}` | Anonymous | Sets a 10-minute AES-256-GCM login cookie holding state, nonce and PKCE verifier (nothing is stored on the server) and redirects to OIDC. The callback checks the cookie against the provider and state, refuses a replayed cookie, and uses PKCE S256 and nonce validation before setting the session cookie. It takes one `state` and at most one `code` and one `error`, and ignores other parameters. |
| `GET /v1/session` | Organisation | `org_id`, `csrf_token`, `idp_admin`, `minimum_signers` |
| `POST /v1/logout` | Organisation | Ends the session |
| `PUT /v1/org/policy` | IdP administrator | `{"minimum_signers":2}`. Accepted values are 1 and 2. Raising the minimum also raises it on pending drafts. Lowering it affects future drafts. |
| `GET /v1/org/keys` | Organisation | Own keys and status, with private `credential_id` for passkeys |
| `POST /v1/org/keys/ed25519` | Organisation | `public_key` and optional `dns_domain`. Returns the key record with `key_id` and `assurance`. |
| `POST /v1/org/keys/webauthn/options` | Organisation | Creates a registration ceremony and returns `ceremony_id`, `challenge`, `rp_id`, `user_handle`, `user_name` and `timeout_ms`. The browser uses attestation `none` and requires user verification. A member holds at most 8 live registrations; the oldest is dropped first. |
| `POST /v1/org/keys/webauthn` | Organisation | `ceremony_id`, `credential_id`, `attestation_object`, `client_data_json` and optional `dns_domain`. Returns the key record. |
| `POST /v1/org/keys/{key}/revoke` | Key owner or IdP administrator | Appends `key.revoke` |
| `POST /v1/testers` | Anonymous, 10 per hour per IPv4 address or IPv6 /64 | `name`, Ed25519 `public_key`. Returns `tester_id`, `token_id` and `token`. |
| `POST /v1/tester/tokens` | Tester | Issues an additional `token_id` and `token`. |
| `DELETE /v1/tester/tokens/{token_id}` | Tester | Revokes an API token owned by the tester. |
| `POST /v1/org/testers/invitations` | Organisation member with an enrolled key that is not revoked | No body. Returns a single-use `invitation_code` and `expires_at` (7 days). At most 100 live codes per organisation. |
| `POST /v1/tester/invitations` | Tester | `{"invitation_code":"..."}`. Allows the tester's key for the issuing organisation and returns `org_id`. |
| `POST /v1/org/testers` | Organisation member with an enrolled key that is not revoked | `{"fingerprint":"<base64 SHA-256 of the tester's Ed25519 public key>"}` adds an allow-list entry (at most 1,000). |
| `DELETE /v1/org/testers/{fingerprint}` | Organisation member with an enrolled key that is not revoked | Removes an allow-list entry and deletes the organisation's drafts for that key that are not issued; the fingerprint is unpadded base64url. |

A token's raw value is returned only at creation. Tester identity in an issued grant comes from the associated account. The tester can prove control of its key during verification.

Signer assurance defaults to `idp-member` and changes to `idp-admin` when the IdP attests that role. To bind `domain-control` at enrolment, publish the TXT record `scopex-key=<padded base64 key fingerprint>` at `_scopex.<domain>` and use that organisation domain as `dns_domain`. This prefixed form is the recommended one; the bare fingerprint is accepted too. A missing or different record is refused with `400 invalid_request`. A failed lookup gives `503 dns_unavailable`: try again later. The fingerprint is the core `sig.KeyFingerprint` value. For raw Ed25519 it is SHA-256 of the 32 public-key bytes. For a P-256 passkey it is SHA-256 of the uncompressed point. The enrolled assurance is part of the immutable `key.add` leaf. Passkey IDs remain private to their owner.

## Grants

1. A tester whose key the organisation has allowed (invitation or allow-list) posts `/v1/tester/drafts` with `org_id`; otherwise the answer is `403`. An organisation member can instead post `/v1/org/drafts` with `tester_id`. Both bodies take `targets`, `exclusions`, `not_before`, `not_after`, `activities`, `constraints`, `contact` and `notes` in the core grant formats. Scopexd supplies the organisation domains, tester key and name, ID, salt and `issued_at`. The response is the canonical grant. Keys used for approval must be enrolled by its pinned `issued_at`. Drafts pass the core breadth limits (no target wider than a registrable domain, IPv4 /16 or IPv6 /48) and each target records its `basis`. A tester account holds at most 20 open drafts. A tester can add no more drafts to an organisation that already holds 20 for the same public key, whichever account made them; members of the organisation still can. An organisation holds at most 200; testers can add drafts only while it has fewer than 150, so its own members keep the rest (`429 quota_exceeded`). Unpublished drafts are deleted 14 days after creation or once their window has ended.
2. The organisation lists pending drafts with `GET /v1/org/drafts?cursor=0&limit=50`. The response has `drafts`, `next_cursor` and `has_more`. An organisation session or the owner tester token can fetch `GET /v1/grants/{grant}` to review the exact canonical bytes. A member with an enrolled key that is not revoked can discard a draft with `DELETE /v1/org/drafts/{grant}`, which also deletes its approvals. An approver can take back their own pending approval with `DELETE /v1/org/drafts/{grant}/approval`. Both need the CSRF token and return `204`, or `409 conflict` once the grant is in the log.
3. Send a detached envelope as `{"signature":{...}}` to `POST /v1/org/drafts/{grant}/sign`. For Ed25519, use `scopex grant sign` on the downloaded canonical grant. For a passkey, first post `{"key_id":"..."}` to `/v1/org/drafts/{grant}/sign/options`. The returned `challenge` is the SHA-256 digest of the exact grant. Use the returned RP ID, credential ID and timeout in the passkey request and require user verification. Include `ceremony_id` and `credential_id` beside the envelope. Ceremonies expire after five minutes, and a member holds at most 8 live ones for signing and revocation. The server binds each live ceremony to its session, purpose, grant and selected key, and consumes it before validating the signature.
4. The server returns `202` with `status:"pending"`, `signatures_received` and `minimum_signers` when another approval is required. A two-signer policy requires signatures from two distinct OIDC principals with distinct keys. A revoked key's pending approval is excluded. A key enrolled as `idp-admin` can approve only in a session with that role: otherwise signing and its options answer `403 admin_role_required`. The role is read at sign-in, so a lost role takes effect at the next sign-in, at most eight hours later. Revoking a grant with such a key stays possible. The final signature returns a canonical bundle with `200`. The issue leaf and signed checkpoint commit together. Owners can recover a bundle from `GET /v1/grants/{grant}/bundle`.
5. To revoke an issued grant, a signer posts `{"key_id":"..."}` to `/v1/org/grants/{grant}/revoke/options`. The response includes the signed intent's digest as `challenge` and its timestamp as `revoked_at`. For a raw key sign the challenge bytes with Ed25519, but only after recomputing them: the challenge is the revocation digest of the organisation ID, the grant digest and `revoked_at`, as `docs/WIRE.md` defines it. Take the organisation ID and the grant digest from your own copy of the grant. Never sign a challenge that differs, because the server could have sent the digest of a grant, and the signature would then approve that grant. For a passkey use the returned credential and challenge. Post the envelope and `ceremony_id` to `/v1/org/grants/{grant}/revoke`. Passkey assertions also send `credential_id`. Revocation returns `204` and publishes the signed revocation with a new checkpoint. Public passkey revocations accept the standard browser assertion fields without authenticator extensions.

An organisation session lists its issued grants with `GET /v1/org/grants?cursor=0&limit=50`. The response has `grants`, `next_cursor` and `has_more`. Each grant has `grant_id`, `grant_digest`, `issued_at`, `not_before`, `not_after`, `signer_key_ids` and `revoked_at` (null while not revoked). Expired and revoked grants are included. Keep paging while `has_more` is true, including through empty pages. Start each new listing from cursor 0, because entries follow draft creation order and an older draft can be issued later. To find the grant ID for a digest in the public log, use `GET /v1/org/grants?digest=<digest>` alone. It takes the hex form that `scopex monitor follow` prints, unpadded base64url, or the padded base64 of the monitor's JSON output, webhooks and this list; URL-encode the last one. `grants` is empty if the organisation has no such grant.

The browser pages at `/login` and `/passkeys` provide sign-in, registration and grant review and signing ceremonies. The review lists every target and marks each one with basis `asserted` as "Asserted" with a warning that it is not under a domain the organisation proved, says that address exclusions do not apply to host names and that business hours apply every day, weekends included, shows the fingerprint of the tester's key, and marks the tester's name, the contact and the notes as not checked. A passkey needs ES256 or EdDSA: an authenticator that offers only RS256 cannot be enrolled. The other operations use the JSON API.

## Public log and monitor

The checkpoint response has `size`, `checkpoint`, `log_public_key` and `extras`. Obtain the expected log key and origin independently before trusting any checkpoint. Proof formats match the core CLI and the wire reference.

| GET path | Result |
|---|---|
| `/v1/log/checkpoints/latest` | Latest signed checkpoint |
| `/v1/log/checkpoints/{size}` | Published checkpoint at that exact size |
| `/v1/log/checkpoints/{size}/anchoring` | Latest anchoring evidence saved for that checkpoint: `size`, `checkpoint`, `log_public_key`, `cosignatures` (C2SP signature lines, possibly empty) and optional `timestamp_proof` (detached OpenTimestamps proof of the SHA-256 of the checkpoint). Check it with `scopex anchor verify`. |
| `/v1/log/entries/{index}` | Exact canonical leaf at the zero-based index |
| `/v1/log/proofs/inclusion?index=N&size=S` | Inclusion proof at a published size |
| `/v1/log/proofs/consistency?from=A&to=B` | Consistency proof between published sizes |
| `/v1/log/orgs/{org}/entries?cursor=0&limit=50` | `entries` as `{index,entry}`, `tree_size`, `next_cursor`, `has_more`. The cursor is a public leaf position. Keep paging while `has_more` is true, including through empty pages. Save `next_cursor` for the next poll. |
| `/v1/orgs/{domain}` | Public organisation register leaf and index |
| `/v1/log/orgs/{org}/grants/{digest}/revocation?from=N` | Signed revocation status (WIRE.md "Signed revocation status") for the grant and all its signer keys, consistent from tree size `N` (the bundle checkpoint's size). Use unpadded base64url for the digest. |
| `/v1/log/orgs/{org}/keys/{key}/revocation?from=N&grant=<digest>` | Signed status for a grant the key signed, which covers the key. `404` if the key did not sign that grant. |
| The two paths above without query | Legacy `{"revoked_at":null}` or UTC timestamp. Unsigned: verifiers report `revocation_unverified`. Kept for older scopex-mcp builds. |

`POST /v1/revocation-status` takes the core `RevocationQuery` (`v`, `org_id`, `grant_digest`, sorted `signer_key_ids`, `from`) and returns the `RevocationStatus`: a fresh checkpoint signed by the log key, a consistency proof from `from`, every `grant.revoke` and `key.revoke` leaf for the queried subjects with an inclusion proof, and a signed `not_revoked` note for the rest. Pass it to `verify.Policy.RevocationStatus`. A query that does not match a logged grant gets `400` or `404`.

## Online verification

Post `{"bundle":{...},"target":"https://example.test/path"}` to `/v1/verify`. Embed the raw bundle JSON so the signed grant retains its exact canonical bytes. The daemon runs the core verifier with the configured log key and signed revocation status built in the same snapshot, and returns its verdict unchanged. Verdicts use HTTP `200`, including negative verdicts. A bad credential or malformed outer request gets an HTTP error.

Alternatively, a grant owner can create a 24-hour token by posting to `/v1/grants/{grant}/presenters`. The response includes `token_id`, `token` and `expires_at`. Supply `grant_id`, `presenter_token` and `target` to `/v1/verify`. That response omits the grant's untrusted free text. Owners can delete a token at `/v1/grants/{grant}/presenters/{token_id}`. Presenter tokens work only on the verification route for their grant.

For optional tester proof, get `/v1/verify/nonce`, then sign the bytes of `scopex tester proof v1` followed by a NUL byte and the decoded 32-byte nonce with the tester's Ed25519 key. Supply `"tester_proof":{"nonce":"...","signature":"..."}` with either verification request. A nonce expires after five minutes and can be consumed once. Each client (IPv4 address or IPv6 /64) holds at most 64 live nonces; older ones are dropped first.

## Audit and operational state

The private `server_audit` table records security-relevant actions with UTC time, request ID, organisation, pseudonymous actor, action and resource. Account, token, approval and policy changes write their audit rows in the private state transaction. Mutations of the core log record a request before publication and record success after the log transaction. SQLite publication is serialised. On restart, scopexd checks the signed head and reconciles the pending list against issued grants. A grant whose success could not be recorded gets the audit action `grant.issue.reconciled` at the next start or sweep, and its stored approvals are deleted. Sessions survive restarts; sign-in cookies (when `login_key_file` is unset), nonces and ceremonies expire on restart. The per-client rate limiter keys IPv6 clients by /64 and, when full, drops its least recently used buckets instead of refusing new clients.

## Smoke test

From the repository root, run `scripts/e2e-server.sh` with Go, curl and jq available. It starts scopexd and a fake OIDC provider on ephemeral loopback ports, generates synthetic keys with the CLI and checks login, tester invitation, publication, proofs, witness cosignatures (in-repo `scopex-witness`) and a pending timestamp from a loopback calendar fake, tester binding, revocation and signed revocation status. The script stops all processes and removes its temporary fixture data on exit.
