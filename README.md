# Scopex

Verifiable authorisation for security testing. The organisation that owns a system signs a grant (targets, exclusions, window, activities, tester) with a passkey or Ed25519 key; the grant's digest goes into a public append-only transparency log; an AI agent, tool or person verifies the grant before touching the target. A forged or edited PDF fails; a revoked, expired, out-of-scope or stolen grant is reported as such.

- Design and threat model: `docs/DESIGN.md`. Wire formats: `docs/WIRE.md`. Server API: `docs/API.md`. Agents: `docs/MCP.md`. Witnesses, Bitcoin timestamps, monitors: `docs/ANCHORING.md`.
- Known limitations: `docs/LIMITATIONS.md`. Reporting a vulnerability: `SECURITY.md`.

## Status

Pre-release. The formats are versioned but may still change. There is no hosted service; you run it yourself. It has not been independently audited.

## Why

An AI model asked to help with a security test is usually shown a scope letter. It cannot tell a real one from a forgery. Scopex replaces "read the PDF" with "verify the signature, the log entry, the window, the target and the revocation status", and gives the agent one decision: in scope for this exact target and activity, or not.

## Binaries

| Binary | Role |
|---|---|
| `scopex` | CLI: keys, grants, bundles, PDFs, log proofs, monitor, anchoring. Runs the whole flow locally against a SQLite file. |
| `scopexd` | Multi-tenant server: organisation sign-in through Google Workspace or Microsoft Entra, signer keys, tester accounts, grant drafting and signing, revocation, public log API, verify API. |
| `scopex-mcp` | MCP server for AI agents: `verify_authorisation`, `check_target`, `grant_summary`. |
| `scopex-witness` | Independent witness that cosigns log checkpoints. |

## Build and test

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/...
go test ./...
bash scripts/e2e.sh            # CLI flow
bash scripts/e2e-server.sh     # server with a fake identity provider
bash scripts/e2e-pdf-mcp.sh    # PDF carrier and MCP
bash scripts/e2e-anchor.sh     # witness, timestamps, monitor
```

Pure Go, no cgo; Linux first, also macOS and Windows.

## Install

```sh
go install github.com/magrathean-uk/scopex/cmd/...@latest
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
