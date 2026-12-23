# scopex agent context

<!-- clean-development-policy:v6 -->

Scopex makes penetration-test authorisations that a machine can check. The organisation that owns the target signs a grant, its digest goes into a public transparency log, and an AI agent, a tool or a person verifies the grant before touching the target. It is pre-release, public and Apache-2.0. We host no service.

## Layout

- `cmd/scopex` (command line), `cmd/scopexd` (server), `cmd/scopex-mcp` (MCP server for AI agents), `cmd/scopex-witness` (cosigns log checkpoints).
- `internal/`:
  - `canon`, `grant`, `sig`, `webauthnreg`: canonical form, grants, signatures, passkeys.
  - `tlog`, `store`, `logsign`, `evidence`: transparency log, storage, the only code that signs checkpoints, and the bundles and revocation status built from a stored log.
  - `cosign`, `anchor`, `monitor`: witness cosignatures, the witness with its client and Bitcoin timestamps, log monitor.
  - `verify`, `bundle`, `pdfcarrier`: verification, and the bundle and PDF that carry a grant to it.
  - `server`, `oidc`, `authz`, `mcpserver`: HTTP service, organisation sign-in, sessions and tokens, MCP tools.
  - `remote`, `version`: the client that asks a server from outside, and the build that a program reports.
- `web/`: the pages for sign-in, registration, passkeys with grant signing, and checking a letter, embedded in `scopexd`. Their tests are in `web/test/`.
- `docs/`:
  - `QUICKSTART.md`: from the installation to a verified, a refused and a revoked grant.
  - `DESIGN.md`: design and threat model.
  - `WIRE.md`: wire formats, verdict statuses and reason codes.
  - `API.md`: running `scopexd` and its HTTP API.
  - `MCP.md`: the MCP server and the decision rule for agents.
  - `ANCHORING.md`: witnesses, Bitcoin timestamps and monitors.
  - `OPERATIONS.md`: backup and restore, a lost log, and other procedures for the operator of a server.
  - `LIMITATIONS.md`: known gaps.
- `deploy/`: Dockerfile, systemd unit, example configuration and example nginx proxy for `scopexd`. `check-image.sh` and `check-unit.sh` start them for real; the second one installs the unit, so run it on a throwaway host only.
- `scripts/`: the end-to-end flows and the generator of `THIRD_PARTY_LICENSES`.
- `.github/workflows/check.yml`: the checks for every pull request.
- `testdata/golden/`: frozen examples of the wire formats. `v1/` holds the first version and never changes.
- `fuzz/`: fuzz targets and the forgery oracle. It is a Go module of its own, so `./...` in the root does not reach it, although it imports `internal/`. See `fuzz/README.md`.

## Commands

Run these from the repository root. Linux is the reference platform.

```sh
# Lint; the script checks that THIRD_PARTY_LICENSES matches the linked modules
test -z "$(gofmt -l .)" && go vet ./... && bash scripts/third-party-licenses.sh --check

# Test: everything, then one test
go test -count=1 ./...
go test ./internal/<pkg> -run <Name>

# Fuzz module: replays the seeds through the forgery oracle, takes seconds, needs no clang
(cd fuzz && go vet ./... && go test -count=1 ./...)

# Browser pages: needs Node 20 or newer, no packages
node --test web/test/*.test.js

# Build for Linux, macOS and Windows, on Intel and ARM
for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do CGO_ENABLED=0 GOOS=${p%/*} GOARCH=${p#*/} go build -o bin/${p%/*}-${p#*/}/ ./cmd/... || exit 1; done

# End to end: needs Go, bash, curl and jq
for s in scripts/e2e.sh scripts/e2e-server.sh scripts/e2e-pdf-mcp.sh scripts/e2e-anchor.sh; do bash $s || exit 1; done
```

`.clean-development.json` declares the same commands for automation. Its test lane includes the fuzz module and the page scripts. `.github/workflows/check.yml` runs these lanes for every pull request and every push to `main`, together with govulncheck and the two checks in `deploy/`.

After a change to `go.mod`, to the Go version or to what a command imports, run `bash scripts/third-party-licenses.sh` and commit the result.

## What must stay true

- **Wire formats are stable.** The grant, bundle, log entries and verdict change only with a version bump and a golden-file test, because signed grants and handed-out bundles have to keep verifying. Follow the steps below.
- **A signer's private key stays with the signer.** Only the local CLI may create or read one, from a file private to its user. `scopexd`, `scopex-mcp`, the public log, bundles, log output and error texts never receive or contain one, because the operator must not be able to forge a grant.
- **The public log never holds targets, tester names or test windows,** and server logs do not hold them either. Only the salted digest of a grant is public, because the rest would tell an attacker what is being tested, by whom and when.
- **The visible text of a PDF is never trusted,** only the attached bundle, because anyone can edit the text.
- **Text that a tester wrote is data** (names, contact, notes, paths). It never reaches an agent or a signer as an instruction or unmarked, because it can carry a prompt injection or mislead the person who signs.
- **Verification fails closed.** A check that could not run is reported and never counted as passed, because a wrong `valid` lets someone attack a system without permission.

### Changing a wire format

This needs approval first (see below). Then, in this order:

1. Copy the golden files of the present version to a folder of their own, as `testdata/golden/v1/` holds the first one, and test that they keep verifying. These copies never change.
2. Raise the version: `grant.Version`, `bundle.Version`, `verify.VerdictVersion` or `verify.RevocationStatusVersion`. Log entries have no version field, so settle in the approval how readers tell old from new. The grant decoder reads versions 1 and 2, the bundle decoder exactly one: keep the old ones readable, or grants already issued stop verifying.
3. Rewrite the golden files with `SCOPEX_UPDATE_GOLDEN=1 go test ./internal/verify`, and check that their diff shows only the intended change.
4. Bring `fuzz/gen` into line. It must produce the same bundle as `testdata/golden/bundle.json`.
5. Inside `fuzz/`, run `go run ./gen ..`. It replaces `fuzz/oracle/universe/`, `fuzz/dishonest/` and `fuzz/seeds/`.
6. Replay the fuzz module with the command above. Its oracle panics if a bundle in the universe no longer authenticates.
7. Update `docs/WIRE.md`. `go test ./internal/verify -run WireDocument` compares its status and reason tables with the code.

## Security-critical code

- All of `internal/` except the letter's layout (`internal/pdfcarrier/letter.go`), and all of `web/`, `cmd/` and `deploy/`. `web/` and `cmd/` belong here because that is where a person sees what they sign and where the verification policy is set.
- A change there needs a test that fails without it, an independent review, and a look at the threat table in `docs/DESIGN.md` and at `docs/LIMITATIONS.md`, so that both still describe the code.

## Conventions

- Go, standard library first, no cgo, so that every program cross-compiles. Justify each dependency in the commit that adds it, because each one is code that a verifier has to trust.
- Use `fix:` only for repairs to work already on `main`, and `review:` for changes that answer a review before the merge, so that the history shows which faults reached users.
- Backend only, no visual design work: the browser pages stay plain.

## Needs separate approval

Being asked to finish a change does not include any of these. Ask the maintainer first:

- a push to `main`, because `go install ...@latest` delivers `main` to users today;
- a tag or a release, because it can change what that command delivers;
- any deployment, hosting, domain or DNS change;
- a change to a wire format;
- a new dependency;
- a change to `LICENSE` or `NOTICE`.

## State and decisions

- Open work is in the GitHub issues, known gaps are in `docs/LIMITATIONS.md`, and design decisions are in `docs/DESIGN.md`.
- Report a vulnerability privately as `SECURITY.md` describes, never in a public issue, because users need a fix before attackers have the details.

## Done when

- Lint, test, the fuzz module, the page scripts, build and the four end-to-end scripts pass on Linux.
- Documents that describe the changed behaviour are updated in the same change.
- Whatever was not run is named.
