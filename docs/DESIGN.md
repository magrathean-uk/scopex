# Scopex design (v1)

Scopex lets the organisation that owns a system issue a penetration-test authorisation that a machine can check. An AI agent (or a human, or a tool) asked to test a target verifies the grant instead of reading a PDF that anyone can forge.

## Problem

Today a tester shows an AI model a scope letter. The model reads pixels. A forged letter is indistinguishable from a real one. Existing work either gates one vendor's own scanner on DNS proof (proprietary, per vendor), vets the tester's organisation (model providers' verification programmes), or publishes machine-readable disclosure policy that explicitly proves no ownership or authorisation (IETF draft-behring-cvd-policy). Nothing gives a vendor-neutral, per-engagement, cryptographically signed grant.

Constraints: a small testing firm cannot get DNS changed at the client for each job; email approval is too weak; the artefact should be a document signed with a key held by the client's head of security; verification should rest on a public ledger; the service is free to use and can be run by anyone.

## Model

Parties: the **organisation** (owns targets), its **signers** (people entitled to authorise testing), the **tester** (firm or person, holds a tester key), the **verifier** (AI agent, tool or person), the **operator** (runs Scopex), **witnesses** and **monitors** (third parties watching the log).

Trust goal: the operator cannot alter a grant after a signer has signed it, and never holds a signer's private key. Signing keys never leave the organisation's people. What the operator asserts goes into a log that others can audit.

The operator is not prevented from enrolling a key of its own for an organisation, signing a grant with it and logging both. Under the default policy that grant verifies as `valid`, with `identity_operator_attested` as information only. These controls detect or refuse operator misbehaviour:

- Forging: a monitor that follows the organisation's domain reports the added key and the grant. A verifier that sets both `--dns-check` and `--require-independent-identity` returns plain `valid` only when every signing key is listed in the organisation's `_scopex.<domain>` TXT record.
- Hiding (showing a verifier a log that monitors do not see): comparing checkpoints between independent readers, or requiring witness cosignatures with `scopex anchor verify`.
- Rewriting: the consistency check against a checkpoint that a monitor or witness saved earlier. A Bitcoin timestamp shows that a checkpoint existed by a given time.

None of these protects a verifier by default. Monitors, witnesses and timestamps have to be set up, and grant verification checks neither cosignatures nor other readers' checkpoints. `scopex-mcp` runs the DNS check by default on a host with a network, but without `--require-independent-identity` it still accepts an `idp-admin` key that DNS does not list. See [Known limitations](LIMITATIONS.md) for what remains open.

### Organisation identity (one-time, done by the organisation, not the tester)

An organisation binds itself to its domain(s) once. Methods, each recorded with an assurance level:

| Method | How | Level |
|---|---|---|
| `oidc-tenant` | Signer logs in through the company identity provider (Google Workspace `hd` claim; Microsoft Entra tenant with verified domain). The provider-signed ID token is kept as evidence. | `tenant` |
| `dns` | TXT record `_scopex.<domain>` holding an org key fingerprint. Optional, strongest, never required per engagement. | `domain-control` |
| `eseal` | Qualified electronic seal or signature (eIDAS) over the org registration. Deferred past v1; keep the enum value. | `qualified` |

### Signers

A signer enrols a key while authenticated through the organisation's identity provider:

- WebAuthn passkey or hardware key (default; nothing to install, private key never leaves the authenticator), or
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

Anchoring: each checkpoint can be cosigned by independent witnesses (C2SP tlog-witness) and is periodically timestamped into Bitcoin through OpenTimestamps calendars. Both are pluggable and off by default in tests. This is what makes operator rewriting detectable by outsiders.

### Bundle and PDF

A **bundle** is everything needed to verify offline: grant, signatures, the org and key log entries with inclusion proofs, the grant entry with inclusion proof, a signed checkpoint, optional witness cosignatures and timestamp proof, optional identity evidence. The **PDF** is a human-readable authorisation letter that carries the bundle as an embedded file plus the grant id and verify URL. The PDF text is never trusted; only the embedded bundle is.

### Verification

Inputs: a bundle, PDF or grant id; the target about to be tested; the current time; optionally a tester proof of possession (signature over a verifier nonce with the tester key in the grant).

Checks, in order: schema and canonical form; signatures against keys; keys and org present in the log with valid inclusion proofs against a checkpoint signed by the log key; key valid at `issued_at` (not revoked before); signer assurance meets policy; time window; target matches a target and no exclusion (normalised: IDNA, case, trailing dot, default ports, IP literals; exclusions win; deny by default); revocation (online: ask the log for a `grant.revoke`; offline: report checkpoint age); tester bound or not.

Output: a structured verdict with `status` (`valid`, `valid-with-warnings`, `invalid`, `expired`, `not-yet-valid`, `revoked`, `target-not-in-scope`, `unverifiable`), machine reason codes, per-target basis, assurance levels, checkpoint age, and `tester_bound`. Free-text fields from the grant are returned separately, length-limited and labelled as untrusted data, so a grant cannot carry instructions to the agent reading it.

### Threats

| Threat | Answer |
|---|---|
| Forged PDF | No valid signature, no log entry: `invalid`. |
| Stolen genuine grant | Tester key proof of possession; without it `tester_bound=false` and the verdict says so. |
| Insider without authority signs | Signer assurance levels, default policy, optional two-signer rule, org monitoring of its own log entries. |
| Operator registers a fake org or key | Entries are public; identity evidence is provider-signed and checkable by bundle holders; a logged DNS level is only the operator's claim until the verifier checks live DNS (`--dns-check` with `--require-independent-identity`). |
| Operator rewrites or forks the log | Consistency proofs, witness cosignatures, Bitcoin timestamps. |
| Use after revocation | Online revocation lookup; offline verdicts carry checkpoint age and a freshness limit. |
| Look-alike targets | IDNA and normalisation before matching; mixed-script hostnames flagged. |
| Prompt injection through grant text | Enumerated fields wherever possible; free text bounded and returned as labelled data. |

## Components

- `scopex` (CLI): keygen, grant create/sign/verify, bundle and PDF build/extract, log inspection, monitor.
- `scopexd` (server): multi-tenant JSON API over HTTPS. Organisations, signers, testers, grant drafting and signing, revocation, public log read API, verify API. Minimal static pages only where a browser is required (login, passkey ceremony). SQLite storage (pure Go driver, WAL) behind a storage interface; Postgres deferred.
- `scopex-mcp`: MCP server (stdio and HTTP) exposing `verify_authorisation`, `check_target`, `grant_summary` to AI agents; holds the tester key for proof of possession.
- Go module, no cgo, builds and tests on Linux first; also macOS and Windows.

## Non-goals (v1)

Visual design, billing, eIDAS seals, Postgres, hosting and domain, being a legal contract (the grant references the real contract by digest if the parties want), authorising anything the organisation does not own.

## Changes since this design

The verdict statuses and policies grew after a security review: see `docs/WIRE.md` ("Changes of 5 December") for `target-partially-excluded`, `activity-not-authorised`, `tester-unbound`, `identity_basis`, signed revocation status and target breadth limits, and `docs/LIMITATIONS.md` for what is still open.
