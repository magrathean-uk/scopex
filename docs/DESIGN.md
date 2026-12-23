# Scopex design (v1)

Scopex lets the organisation that owns a system issue a penetration-test authorisation that a machine can check. An AI agent (or a human, or a tool) asked to test a target verifies the grant instead of reading a PDF that anyone can forge.

## Problem

Today a tester shows an AI model a scope letter. The model reads pixels. A forged letter is indistinguishable from a real one. Existing work either gates one vendor's own scanner on DNS proof (proprietary, per vendor), vets the tester's organisation (model providers' verification programmes), or publishes machine-readable disclosure policy that explicitly proves no ownership or authorisation (IETF draft-behring-cvd-policy). Nothing gives a vendor-neutral, per-engagement, cryptographically signed grant.

Constraints: a small testing firm cannot get DNS changed at the client for each job; email approval is too weak; the artefact should be a document signed with a key held by the client's head of security; verification should rest on a public ledger; the service is free to use and can be run by anyone.

## Model

Parties: the **organisation** (owns targets), its **signers** (people entitled to authorise testing), the **tester** (firm or person, holds a tester key), the **verifier** (AI agent, tool or person), the **operator** (runs Scopex), **witnesses** and **monitors** (third parties watching the log).

Trust goal: the operator cannot change a grant that a signer made and cannot use a signer's key, which is never sent to it. What the operator can still do has to be detected or refused by others:

- Forging: it can enrol a key of its own for an organisation, sign a grant with it and log both. Under the default policy that grant verifies as `valid`, with `identity_operator_attested` as information only. A monitor that follows the organisation's domain reports the key and the grant. A verifier that sets both `--dns-check` and `--require-independent-identity` gives plain `valid` only when every signing key is listed in the `_scopex.<domain>` TXT record of a domain that covers the target.
- Misleading: it serves the signing page and the revocation challenge, so it can mislead a signer about what is being signed.
- Hiding, which means showing a verifier a log that monitors do not see: comparing checkpoints between independent readers detects it, and so do witness cosignatures checked with `scopex anchor verify`.
- Rewriting: the consistency check against a checkpoint that a monitor or witness saved earlier detects it. A Bitcoin timestamp shows that a checkpoint existed by a given time.

None of these controls is on by default, except the DNS lookup in `scopex-mcp`, which alone does not refuse an `idp-admin` key that DNS does not list. Monitors, witnesses and timestamps have to be set up, and grant verification checks neither cosignatures nor other readers' checkpoints. [LIMITATIONS.md](LIMITATIONS.md) lists what remains.

### Organisation identity (one-time, done by the organisation, not the tester)

An organisation binds itself to its domain(s) once. `scopexd` registers organisations only through `oidc-tenant`. The level is the operator's statement. Methods, each recorded with an assurance level:

| Method | How | Level |
|---|---|---|
| `oidc-tenant` | Signer logs in through the company identity provider (Google Workspace `hd` claim; Microsoft Entra tenant with verified domain). The provider-signed ID token is kept as evidence. | `tenant` |
| `dns` | TXT record `_scopex.<domain>` holding an org key fingerprint. Optional, never required per engagement. As a registration method it can be recorded only with the CLI (`scopex org add`), which does not check the record. | `domain-control` |
| `eseal` | Qualified electronic seal or signature (eIDAS) over the org registration. Deferred past v1; keep the enum value. | `qualified` |

### Signers

A signer enrols a key while authenticated through the organisation's identity provider:

- WebAuthn passkey or hardware key (default; nothing to install; the private key of a synced passkey can leave the device through the provider's sync, and Scopex accepts such passkeys and does not record it), or
- a raw Ed25519 public key (automation, CLI, tests).

Signer assurance is recorded per key: `idp-admin` when the provider attests an admin or security-admin role (Entra `wids` directory role claim for Global Administrator or Security Administrator; Google Workspace admin status through the Admin SDK when the scope is granted), `idp-member` for any tenant member, `domain-control` when the key fingerprint is in the DNS TXT record. Default verification policy accepts `idp-admin` or `domain-control`; `idp-member` grants verify with a warning status, so an intern cannot silently authorise a test. An organisation may set a policy requiring two signers.

### Grant

A grant is canonical JSON (RFC 8785, JCS). Fields: `v`, `grant_id` (random 128-bit, base32), `org_id`, `org_domains`, `tester` (name, tester public key), `targets[]`, `exclusions[]`, `not_before`, `not_after` (max 90 days), `activities[]` (enumerated: `recon`, `vuln-scan`, `exploit`, `social-engineering`, `physical`, `dos`, `credential-attacks`, `post-exploitation`), `constraints` (enumerated flags such as `no-dos`, `no-data-exfil`, `business-hours-only` with a timezone and window), `contact` (emergency contact), `notes` (free text, max 500 chars), `salt`, `issued_at`.

Targets are typed: `domain` (exact or `*.` wildcard), `url` (scheme, host, port, path prefix), `cidr` (IPv4 or IPv6), `cloud-account` (provider + account id), `app` (store + bundle id). Each target carries `basis`: `org-domain` when it falls under a verified organisation domain, otherwise `asserted` (the organisation claims it; nobody proved it). Verdicts report the basis per target; internal IP ranges are always `asserted`.

Signatures are detached, over SHA-256 of the canonical grant, in an envelope naming `key_id` and `alg` (`ed25519` or `webauthn` with authenticator data and client data JSON, challenge = the grant digest).

### Transparency log ("blockchain or similar")

An append-only Merkle tree (RFC 6962 hashing), with signed checkpoints in the C2SP signed-note format, the same construction as Certificate Transparency and Sigstore Rekor. No coin, no chain to run. Entry types:

- `org.register` (org id, domains, method, level, evidence digest)
- `key.add`, `key.revoke` (org id, key id, public key, alg, signer assurance, role title)
- `grant.issue` (org id, grant digest, signer key ids, issued_at) and `grant.revoke` (org id, grant digest, signed by a signer)

Privacy: the log never holds targets, tester names or dates of the test window; only the salted grant digest. Anyone can see that organisation X issued a grant at time T; only holders of the grant can link it. That visibility is the point: an organisation (or anyone) can monitor the log for keys and grants issued in its name, as with Certificate Transparency.

Anchoring: each checkpoint can be cosigned by independent witnesses (C2SP tlog-witness) and periodically timestamped into Bitcoin through OpenTimestamps calendars. Both are pluggable and off unless they are configured. They make operator rewriting detectable by outsiders; a deployment without them relies on monitors alone.

### Bundle and PDF

A **bundle** is everything needed to verify offline: grant, signatures, the org and key log entries with inclusion proofs, the grant entry with inclusion proof, a signed checkpoint, optional witness cosignatures and timestamp proof, optional identity evidence. The **PDF** is a human-readable authorisation letter that carries the bundle as an embedded file plus the grant id and verify URL. The PDF text is never trusted; only the embedded bundle is.

### Verification

Inputs: a bundle, PDF or grant id; the target about to be tested; the current time; optionally a tester proof of possession (signature over a verifier nonce with the tester key in the grant).

Checks, in order: schema and canonical form; signatures against keys; keys and org present in the log with valid inclusion proofs against a checkpoint signed by the log key; key valid at `issued_at` (not revoked before); signer assurance meets policy; time window; target matches a target and no exclusion (normalised: IDNA, case, trailing dot, default ports, IP literals; exclusions win; deny by default); revocation (online: ask the log for a `grant.revoke`; offline: report checkpoint age); tester bound or not.

Output: a structured verdict with `status` (`valid`, `valid-with-warnings`, `invalid`, `expired`, `not-yet-valid`, `revoked`, `target-not-in-scope`, `unverifiable`), machine reason codes, per-target basis, assurance levels, checkpoint age, and `tester_bound`. Free-text fields from the grant are returned separately, length-limited and labelled as untrusted data, so a grant cannot carry instructions to the agent reading it.

### Threats

| Threat | Answer |
|---|---|
| Forged PDF | The visible text proves nothing and is never checked. Only the embedded bundle counts: without a valid signature and log entry it is `invalid`. Read the grant from the verifier, not from the page. |
| Stolen genuine grant | Tester key proof of possession; without it `tester_bound=false` and the verdict says so. |
| Insider without authority signs | Signer assurance levels, default policy, optional two-signer rule, org monitoring of its own log entries. |
| Operator registers a fake org or key | Entries are public, so a monitor sees them. `scopexd` keeps the identity evidence private and publishes only its digest, so holders of its bundles cannot check it. The independent check is DNS: `--dns-check` with `--require-independent-identity`. |
| Operator rewrites or forks the log | Consistency proofs checked by monitors; witness cosignatures and Bitcoin timestamps where configured. |
| Use after revocation | Only a live, signed revocation status protects. The age of the checkpoint in an offline bundle does not, because a revoked grant can be put into a fresh bundle. "Not revoked" is the operator's own signed statement. |
| Look-alike targets | IDNA and normalisation before matching; mixed-script hostnames flagged. |
| Prompt injection through grant text | Enumerated fields wherever possible; free text bounded and returned as labelled data. |

## Components

- `scopex` (CLI): keygen, grant create/sign/verify, bundle and PDF build/extract, log inspection, monitor.
- `scopexd` (server): multi-tenant JSON API over HTTPS. Organisations, signers, testers, grant drafting and signing, revocation, public log read API, verify API. Minimal static pages only where a browser is required (login, passkey ceremony). SQLite storage (pure Go driver, WAL) behind a storage interface; Postgres deferred.
- `scopex-mcp`: MCP server (stdio and HTTP) exposing `verify_authorisation`, `check_target`, `grant_summary` to AI agents; holds the tester key for proof of possession.
- Go module, no cgo, builds and tests on Linux first; also macOS and Windows.

### Dependencies

The direct modules in `go.mod`, and why the standard library is not enough:

| Module | Used by | Why |
|---|---|---|
| `filippo.io/edwards25519` | `internal/sig` | Checks that an Ed25519 public key is a canonical point in the prime subgroup; `crypto/ed25519` exposes no point arithmetic. |
| `github.com/fxamacker/cbor/v2` | `internal/sig`, `internal/webauthnreg` | Strict CBOR decoding and CTAP2 encoding for passkeys; there is no CBOR package. |
| `github.com/google/jsonschema-go` | `internal/mcpserver` (tests only) | Checks results against the MCP output schemas; there is no JSON Schema package. |
| `github.com/modelcontextprotocol/go-sdk` | `internal/mcpserver` | The MCP protocol and its stdio and HTTP transports; there is no MCP package. |
| `github.com/pdfcpu/pdfcpu` | `internal/pdfcarrier` | Writes and reads the PDF and its attachment; there is no PDF package. |
| `golang.org/x/crypto` | `internal/anchor` | RIPEMD-160 and legacy Keccak-256, two hash operations of the OpenTimestamps proof format. `ripemd160` is deprecated but needed to verify old proofs. `crypto/sha3` has no legacy Keccak. |
| `golang.org/x/mod` | `internal/tlog`, `internal/store`, `internal/verify`, `internal/anchor`, `internal/monitor`, `internal/mcpserver`, `cmd/scopex` | Signed notes and Merkle tree proofs; there is no package for either. |
| `golang.org/x/net` | `internal/grant` | IDNA host names and the public suffix list; there is no public package for either. |
| `golang.org/x/text` | `internal/pdfcarrier` | Windows-1252 encoding of the letter text; there is no character set package. |
| `modernc.org/sqlite` | `internal/store`, `internal/anchor` | `database/sql` has no driver of its own; this one needs no cgo. |

## Non-goals (v1)

Visual design, billing, eIDAS seals, Postgres, hosting and domain, being a legal contract, authorising anything the organisation does not own.

## Changes since this design

The verdict statuses and policies grew after a security review: see `docs/WIRE.md` ("Changes of 5 December") for `target-partially-excluded`, `activity-not-authorised`, `tester-unbound`, `identity_basis`, signed revocation status and target breadth limits, and `docs/LIMITATIONS.md` for what is still open.
