# scopex agent context

<!-- clean-development-policy:v6 -->
Purpose: Verifiable pentest authorisation grants: signed by the target organisation, logged in a public transparency log, checkable by AI agents

## Commands
- Build: `lane build` (CGO_ENABLED=0 for linux, windows, darwin)
- One test: `go test ./internal/<pkg> -run <Name>`; full suite: `lane test`
- Lint and format: `lane lint` (gofmt, go vet)

## Conventions
- Go, standard library first; no cgo; every dependency justified in the commit that adds it.
- Design and threat model: `docs/DESIGN.md`. Wire formats (grant, bundle, log entries, verdict) change only with a version bump and a golden-file test.
- Use `fix:` only for repairs to work already landed on main. Use `review:` for changes that address pre-merge review.

## Project rules
- Additional project constraints: backend only, no visual design work; no hosting, domain or DNS until the maintainer decides.
- Never: handle or store a signer's private key; put targets, tester names or test windows in the public log; trust PDF text.
- Stop rule (hunts and sweeps): none planned.

## Tier A
- Everything under `internal/` except rendering: canonical form, signatures, WebAuthn, OIDC, log and proofs, verification, target matching, API auth, wire schemas.

## Done when
- lint, test, build and the four `scripts/e2e*.sh` flows pass on Linux (`lane lint && lane test && lane build && lane e2e` on the maintainer's machine; the raw commands are in `.clean-development.json`).

Maintainer state and decisions are kept outside this repository.
