<h1 align="center">Scopex</h1>

<p align="center">Signed, logged grants that prove who authorised a security test and what it covers.</p>

<p align="center">
  <a href="https://github.com/magrathean-uk/scopex/tree/main/docs">Documentation</a> ·
  <a href="https://github.com/magrathean-uk/scopex/blob/main/docs/LIMITATIONS.md">Limitations</a>
</p>

- The organisation that owns a system signs a **grant** (targets, exclusions, window, activities, tester) with a passkey or an Ed25519 key.
- The grant's digest goes into a public append-only transparency log. Targets, tester names and test windows are not published.
- An AI agent, tool or person verifies the grant before touching the target and gets one decision: in scope for this exact target and activity, or not. An altered grant fails, and an expired or out-of-scope one is reported as such. A stolen grant is reported when the tester's key is checked, a revoked one when revocation is checked live. Without that live check no result is plain `valid`. The visible text of the PDF is never checked, so read the grant from the verifier and not from the page.
- By default the operator's word is what ties a signer's key to an organisation. By default `scopex-mcp` also looks for the organisation's keys in DNS, which helps only if the organisation publishes them there. The server's verify API does the same lookup, but the operator's own server makes it, so it is no check on the operator. `scopex bundle verify` and `scopex pdf verify` look only with `--dns-check`. See [Limitations](docs/LIMITATIONS.md).
- Written in Go with no cgo. Linux first, also macOS and Windows.

> [!NOTE]
> Pre-release. The formats are versioned but may still change. There is no hosted service; you run it yourself. It has not been independently audited. Sign-in has been tested only against a local fake provider, not against a live Google or Entra tenant.

## Documentation

- [Quick start](docs/QUICKSTART.md)
- [Design and threat model](docs/DESIGN.md)
- [Wire formats](docs/WIRE.md) and [server API](docs/API.md)
- [Agents and the MCP server](docs/MCP.md)
- [Witnesses, Bitcoin timestamps and monitors](docs/ANCHORING.md)
- [Operating procedures](docs/OPERATIONS.md) for the operator of a server, with backup and restore
- [Known limitations](docs/LIMITATIONS.md)

### Getting started

The [quick start](docs/QUICKSTART.md) leads from the installation to a verified grant, a refused one and a revocation, and points organisations, testers and operators to their next step.

```sh
go install github.com/magrathean-uk/scopex/cmd/...@latest
```

`@latest` gives the newest commit on `main`, which is not a release. To pin a build, name a release or a full commit instead: `@2026.12.0` or `@<commit>`. `scopex version` shows which build is installed, as does `-version` for `scopexd`, `scopex-mcp` and `scopex-witness`.

To see how it works, make a sample grant with synthetic keys. The command asks no server and prints three checks to try:

```sh
scopex demo --out sample
```

To build and test from a checkout:

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/...
go test ./...
(cd fuzz && go test ./...)     # fuzz seeds through every oracle
node --test web/test/*.test.js # browser pages, needs Node 20 or newer
bash scripts/e2e.sh            # CLI flow
bash scripts/e2e-server.sh     # server with a fake identity provider
bash scripts/e2e-pdf-mcp.sh    # PDF carrier and MCP
bash scripts/e2e-anchor.sh     # witness, timestamps, monitor
```

## Features

- `scopex`: the CLI for keys, grants, bundles, PDFs, log proofs, the monitor and anchoring. It runs the whole flow locally against a SQLite file, and takes a tester through a `scopexd` server from the sign-up to the letter.
- `scopexd`: a multi-tenant server with organisation sign-in through Google Workspace or Microsoft Entra, signer keys, tester accounts, grant drafting and signing, revocation, a public log API, a verify API, and a page on which anyone can check a letter.
- `scopex-mcp`: an MCP server for AI agents with `verify_authorisation`, `check_target` and `grant_summary`.
- `scopex-witness`: an independent witness that cosigns log checkpoints.

## Security

Report vulnerabilities privately through the repository's Security tab; see [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
