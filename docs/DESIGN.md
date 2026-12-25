# Scopex design (v1)

Scopex lets the organisation that owns a system issue a penetration-test authorisation that a machine can check. An AI agent (or a human, or a tool) asked to test a target verifies the grant instead of reading a PDF that anyone can forge.

## Problem

Today a tester shows an AI model a scope letter. The model reads pixels. A forged letter is indistinguishable from a real one. Existing work includes scanners that gate their own runs on a proof of ownership such as a DNS record, programmes in which a model provider vets the tester's organisation, a proposed machine-readable disclosure policy that says it does not prove ownership or establish authorisation (the IETF Internet-Draft draft-behring-cvd-policy), and tools that check a signed scope file before they test. Scopex is therefore not the first to sign an authorisation. [Related work](#related-work) names the closest ones that we found and says what Scopex combines.

Constraints: a small testing firm cannot get DNS changed at the client for each job; email approval is too weak; the artefact should be a document signed with a key held by the client's head of security; verification should rest on a public ledger; the service is free to use and can be run by anyone.

## Related work

Checked on 25 December 2026 against each project's public pages and repository. We did not run any of them, and the search was not exhaustive. Where an entry says that a project describes no feature, we found none in what we read.

- [Archytan Hoplite and its SROE format](https://high-archy.tech/hoplite), the closest one: SROE is described as an open, vendor-neutral JSON format. The client and the testing firm both sign the same rules of engagement with Ed25519 (for public bug bounty programmes only the firm signs), and the testing tool checks every test against them, refuses what is outside them and keeps a signed, hash-chained record, with an optional RFC 3161 timestamp. The product page, which is what we read, describes no public log of authorisations and no revocation.
- [OWASP Autonomous Penetration Testing Standard](https://owasp.github.io/APTS/standard/1_Scope_Enforcement/): APTS-SE-001 requires a platform to load machine-readable rules of engagement that refer to signed engagement documentation, and its verification steps test that a missing or invalid signature fails. It is a set of requirements, not a grant format, and its [template](https://owasp.github.io/APTS/standard/appendix/Rules_of_Engagement_Template.md) prescribes none.
- [WARDEN](https://github.com/ma7bor/warden): client and tester both sign the contract with Ed25519, and a gate, an egress proxy and kernel rules keep the agent inside it, with a hash-chained ledger and a stop switch. It describes no public log.
- [aptagent](https://github.com/dyh1213-wq/c2-agent) checks an Ed25519 signature over the rules of engagement, with an `--allow-unsigned` option for lab work. [vervet](https://github.com/copyleftdev/vervet) requires an Ed25519-signed scope manifest for every state-changing technique.
- [ScopeSeal](https://github.com/theguynextd0r/scopeseal): the client records the engagement in a smart contract on the Stellar test network and can revoke it, and anyone can ask whether a tester may test a target now. The targets are public on the chain, and its README says that it does not show which real organisation holds the signing address.
- [From Capability to Assurance in Autonomous Penetration-Testing Harnesses](https://arxiv.org/abs/2609.22664): asks for a signed, expiring and revocable scope grant and an externally anchored audit log. Its reference implementation authenticates the grant with a shared secret (HMAC), and external anchoring is design-only there. The paper recommends an asymmetric signature as the next step.
- [ROE Gate](https://roegate.io/): a gate checks each action of an agent against a rules-of-engagement file and signs a short-lived token for it. The token is the gate's signature, not the client's.
- [PentSeal](https://pentseal.com/): a product that describes DNS or HTTP ownership challenges, a sign-off by a client signer, an enforced window and a tamper-evident proof pack. Its page does not say how a third party could check the sign-off.

Several of these do things that Scopex does not: the tester signs the scope too, the tool itself blocks what is outside it, or a record shows what was done. Scopex answers a verifier that asks; it does not sit in the network path. What we did not find in any of them is all of this together:

- a public transparency log that links a salted digest of each grant to the organisation, so that the organisation can watch what is issued in its name. The log does not publish the targets, the tester or the test window of a grant, but it does show the organisation, its registered domains and that a grant was issued;
- signing by the organisation with a passkey, so that the signer installs nothing;
- a signed revocation status that a verifier asks for live;
- independent witnesses that cosign the log, where they are configured;
- a check of the grant by anyone who holds the letter, without the testing tool. A plain `valid` also needs a live revocation status from the operator, and detecting a stolen grant needs proof of the tester's key.

This is not proof of who the organisation is. By default that rests on the operator's statement, see [Model](#model).

## Model

Parties: the **organisation** (owns targets), its **signers** (people entitled to authorise testing), the **tester** (firm or person, holds a tester key), the **verifier** (AI agent, tool or person), the **operator** (runs Scopex), **witnesses** and **monitors** (third parties watching the log).

Trust goal: the operator cannot change a grant that a signer made and cannot use a signer's key, which is never sent to it. What the operator can still do has to be detected or refused by others:

- Forging: it can enrol a key of its own for an organisation, sign a grant with it and log both. With a live revocation status and otherwise default policy that grant verifies as `valid`, with `identity_operator_attested` as information only, unless the verifier checks DNS and the organisation publishes its keys there: a key that is not among them gives a warning (`key_not_in_dns`). A monitor that follows the organisation's domain reports the key and the grant. A verifier that sets both `--dns-check` and `--require-independent-identity` gives plain `valid` only when every signing key is listed in the `_scopex.<domain>` TXT record of a domain that covers the target.
- Misleading: it serves the signing page and the revocation challenge, so it can mislead a signer about what is being signed.
- Hiding, which means showing a verifier a log that monitors do not see: comparing checkpoints between independent readers detects it, and so do witness cosignatures, checked in grant verification when the verifier has witness keys, or separately with `scopex anchor verify`.
- Rewriting: the consistency check against a checkpoint that a monitor or witness saved earlier detects it. A Bitcoin timestamp shows that a checkpoint existed by a given time.

None of these controls is on by default, except a DNS lookup in two places: `scopex-mcp` (`--dns-check`, on unless set to `false`) and `/v1/verify` of `scopexd` (always). `scopex bundle verify` and `scopex pdf verify` look nothing up unless asked. The lookup warns about a signing key that is missing from the key records that an organisation publishes. It cannot show that a key is forged when the organisation publishes none, and neither default sets `--require-independent-identity`, so such a grant can still verify as `valid`. The lookup of `/v1/verify` is made by the operator's own server, so it is no check on that operator. Monitors, witnesses and timestamps have to be set up. Grant verification checks cosignatures only with witness keys, and never other readers' checkpoints. [LIMITATIONS.md](LIMITATIONS.md) lists what remains.

### Organisation identity (one-time, done by the organisation, not the tester)

An organisation binds itself to its domain(s) once. `scopexd` registers organisations only through `oidc-tenant`. The level is the operator's statement. Methods, each recorded with an assurance level:

| Method | How | Level |
|---|---|---|
| `oidc-tenant` | Signer logs in through the company identity provider (Google Workspace `hd` claim; Microsoft Entra tenant with verified domain). The person confirms the public entry and is an administrator at the provider or publishes a DNS record. Only the digest of the provider-signed ID token is kept. | `tenant` |
| `dns` | TXT record `_scopex.<domain>` holding an org key fingerprint. Optional, never required per engagement. As a registration method it can be recorded only with the CLI (`scopex org add`), which does not check the record. | `domain-control` |
| `eseal` | Qualified electronic seal or signature (eIDAS) over the org registration. Deferred past v1; the enum value is reserved and `scopex org add` refuses it. | `qualified` |

### Signers

A signer enrols a key while authenticated through the organisation's identity provider:

- WebAuthn passkey or hardware key (default; nothing to install; the private key of a synced passkey can leave the device through the provider's sync, and Scopex accepts such passkeys and shows them as `synced` in the organisation's key list), or
- a raw Ed25519 key (automation, CLI, tests). `scopexd` enrols it only with a signature by that key over a challenge of the session, because the public key alone proves nothing.

Signer assurance is recorded per key: `idp-admin` when the provider attests an admin or security-admin role (Entra `wids` directory role claim for Global Administrator or Security Administrator; Google Workspace admin status through the Admin SDK when the scope is granted), `idp-member` for any tenant member, `domain-control` when the key fingerprint is in the DNS TXT record. Default verification policy accepts `idp-admin`, and `domain-control` when the verifier's own DNS check confirms it; `idp-member` grants verify with a warning status, so an intern cannot silently authorise a test. An organisation may set a policy requiring two signers.

### Grant

A grant is canonical JSON (RFC 8785, JCS). Fields: `v`, `log_origin` (the one log that may issue the grant), `grant_id` (random 128-bit, base32), `org_id`, `org_domains`, `tester` (name, tester public key), `targets[]`, `exclusions[]`, `not_before`, `not_after` (max 90 days), `activities[]` (enumerated: `recon`, `vuln-scan`, `exploit`, `social-engineering`, `physical`, `dos`, `credential-attacks`, `post-exploitation`), `constraints` (enumerated flags such as `no-dos`, `no-data-exfil`, `business-hours-only` with a timezone and window), `contact` (emergency contact), `notes` (free text, max 500 chars), `salt`, `issued_at`.

Targets are typed: `domain` (exact or `*.` wildcard), `url` (scheme, host, port, path prefix), `cidr` (IPv4 or IPv6), `cloud-account` (provider + account id), `app` (store + bundle id). Each target carries `basis`: `org-domain` when it falls under a verified organisation domain, otherwise `asserted` (the organisation claims it; nobody proved it). Verdicts report the basis per target; internal IP ranges are always `asserted`.

Signatures are detached, in an envelope naming `key_id` and `alg` (`ed25519` or `webauthn` with authenticator data and client data JSON). Each one covers its purpose (grant or revocation) and the SHA-256 of what is signed. [WIRE.md](WIRE.md) defines the exact message.

### Transparency log

An append-only Merkle tree (RFC 6962 hashing), with signed checkpoints in the C2SP signed-note format, the same construction as Certificate Transparency and Sigstore Rekor. It is not a blockchain: one operator keeps it, with no consensus between parties, no coin and no chain to run. Entry types:

- `org.register` (org id, domains, method, level, evidence digest)
- `key.add`, `key.revoke` (org id, key id, public key, alg, signer assurance, role title)
- `grant.issue` (org id, grant digest, signer key ids, issued_at) and `grant.revoke` (org id, grant digest, signed by a signer)

Privacy: the log never holds targets, tester names or dates of the test window; only the salted grant digest. Anyone can see that organisation X issued a grant, the time at which its text was fixed and, from the checkpoints, when it was published at the latest; only holders of the grant can link it. That visibility is the point: an organisation (or anyone) can monitor the log for keys and grants issued in its name, as with Certificate Transparency. The revocation of a grant with a passkey also publishes the flags and the signature counter of the authenticator, because the signature covers them. Anyone can read from them whether the key is a synced passkey and, for an authenticator that counts, how often it signed between two revocations.

Anchoring: each checkpoint can be cosigned by independent witnesses (C2SP tlog-witness) and periodically timestamped into Bitcoin through OpenTimestamps calendars. Both are pluggable and off unless they are configured. They make operator rewriting detectable by outsiders; a deployment without them relies on monitors alone.

### Bundle and PDF

A **bundle** is everything needed to verify offline: grant, signatures, the org and key log entries with inclusion proofs, the grant entry with inclusion proof, a signed checkpoint, optional witness cosignatures and timestamp proof, optional identity evidence. The **PDF** is a human-readable authorisation letter that carries the bundle as an embedded file plus the grant id and, if a server or a page is given, the address of a page to check it on. The PDF text is never trusted; only the embedded bundle is.

### Verification

Inputs: a bundle, PDF or grant id; the target about to be tested; the current time; optionally a tester proof of possession (signature over a verifier nonce with the tester key in the grant).

Checks, in order: schema and canonical form; signatures against keys; a checkpoint signed by the log key, for the log that the grant names, with the witness quorum if one is configured; keys and org present in the log with valid inclusion proofs; key valid at `issued_at` (not revoked before); signer assurance meets policy; revocation (ask the log for a `grant.revoke`; without an answer the result is a warning at best); time window; target matches a target and no exclusion (normalised: IDNA, case, trailing dot, default ports, IP literals; exclusions win; deny by default); activity; checkpoint age; tester bound or not. Revocation comes before the window and the target, so that a revoked grant is never answered with "wait" or "try another target".

Output: a structured verdict with `status` (`valid`, `valid-with-warnings`, `invalid`, `expired`, `not-yet-valid`, `revoked`, `target-not-in-scope`, `target-partially-excluded`, `activity-not-authorised`, `tester-unbound`, `unverifiable`), machine reason codes, per-target basis, assurance levels, checkpoint age, and `tester_bound`. Free-text fields from the grant are returned separately, length-limited and labelled as untrusted data, so a grant cannot carry instructions to the agent reading it.

### Threats

| Threat | Answer |
|---|---|
| Forged PDF | The visible text proves nothing and is never checked. Only the embedded bundle counts: without a valid signature and log entry it is `invalid`. Read the grant from the verifier, not from the page. |
| Stolen genuine grant | Tester key proof of possession, which names the verifier, the grant and the target, so that a server cannot pass it on to another verifier. Without it `tester_bound=false` and the verdict says so. |
| Insider without authority signs | Signer assurance levels, default policy, optional two-signer rule that one administrator cannot lower alone, administrators can end a member's access, org monitoring of its own log entries. |
| Operator registers a fake org or key | Entries are public, so a monitor sees them. `scopexd` publishes only the digest of the ID token and does not keep the token, so nobody can check the registration against the provider later. The independent check is DNS (`--dns-check`): a logged `domain-control` level counts only when DNS confirms it, and a key missing from published records gives a warning, also when the operator logs a host below the domain that publishes them. For organisations that publish none, add `--require-independent-identity`. |
| Operator rewrites or forks the log | Consistency proofs checked by monitors; a quorum of witness cosignatures, which the verification policy and `scopex monitor follow --witness-key` can require; Bitcoin timestamps where configured. Without witness keys the verdict says `witness_unchecked`. A monitor reports evidence that the server withholds, revocations without a valid signature and grants logged twice. A witness that receives two signed checkpoints of the same size with different roots, or a larger one with a proof from another history, keeps and serves both as evidence, with the limit described in [LIMITATIONS.md](LIMITATIONS.md). |
| Database changed or restored without the log key | A new checkpoint is signed only if the stored tree extends the last signed one. An entry that does not match its hash and a table row that does not match its entry are refused when they are read, and a grant or a revocation is added only if the entries it relies on are in the signed tree. A full audit compares every entry, hash, saved checkpoint and table row, and finds rows that no entry stands behind; `scopexd` runs it after each start and signs nothing more if it fails, and `scopex log audit` runs it on demand. `scopexd` and the CLI refuse to write to a log that is behind the record of its last head beside the database. An older copy of the whole folder is consistent with itself: monitors and witnesses notice it, and `scopexd` stops signing when a configured witness shows a checkpoint that the log signed and does not contain, see [LIMITATIONS.md](LIMITATIONS.md). |
| Use after revocation | Only a live, signed revocation status protects: `--server-url` in the CLI and in `scopex-mcp`. Without one no verdict is plain `valid`. The age of the checkpoint in an offline bundle does not protect, because a revoked grant can be put into a fresh bundle. "Not revoked" is the operator's own signed statement. |
| Operator turns a revocation signature into a grant | Each signature covers its purpose. A signature on a revocation or on a bare digest never verifies on a version 2 grant. |
| Revoked grant copied into another log | A version 2 grant names its log, and a verifier refuses it under any other origin. |
| Look-alike targets | IDNA and normalisation before matching; mixed-script hostnames flagged; no invisible or direction-changing characters in the text and paths of new grants. |
| Prompt injection through grant text | Enumerated fields wherever possible; free text bounded and returned as labelled data. |

## Components

- `scopex` (CLI): keygen and key fingerprints, organisations and signer keys, grant new, show, sign, issue and revoke, detached revocations, proofs for a server (tester key, sign-up, key enrolment), the tester's way through a server from the sign-up to the letter, bundle verification, PDF build, extract and verify, log checkpoints, proofs and audit, monitor, anchoring, and a demonstration.
- `scopexd` (server): multi-tenant JSON API over HTTPS. Organisations, signers, testers, grant drafting and signing, revocation, public log read API, verify API. Minimal static pages where a person needs a browser: sign-in, registration, the passkey page with drafts, invitations and signer policy, and `/verify` for whoever receives a letter. SQLite storage (pure Go driver, WAL) behind a storage interface; Postgres deferred.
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
| `golang.org/x/image` | `internal/pdfcarrier` | The Go Mono font (BSD licence) and its glyph table, for names that Windows-1252 does not cover. It was already part of every build through pdfcpu. |
| `golang.org/x/mod` | `internal/tlog`, `internal/store`, `internal/logsign`, `internal/evidence`, `internal/verify`, `internal/anchor`, `internal/monitor`, `internal/mcpserver`, `cmd/scopex` | Signed notes and Merkle tree proofs; there is no package for either. |
| `golang.org/x/net` | `internal/grant` | IDNA host names and the public suffix list; there is no public package for either. |
| `golang.org/x/text` | `internal/pdfcarrier` | Windows-1252 encoding of the letter text; there is no character set package. |
| `modernc.org/sqlite` | `internal/store`, `internal/anchor` | `database/sql` has no driver of its own; this one needs no cgo. |

## Non-goals (v1)

Visual design, billing, eIDAS seals, Postgres, hosting and domain, being a legal contract, authorising anything the organisation does not own.

## Changes since this design

`docs/WIRE.md` lists what changed in the formats and the verdict on 5 December ("Changes of 5 December") and on 23 December ("Changes of 23 December"). `docs/LIMITATIONS.md` says what is still open.
