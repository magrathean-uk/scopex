#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
work="$(mktemp -d "${TMPDIR:-/tmp}/scopex-anchor-e2e.XXXXXXXX")"
cleanup() {
    rm -f -- "$work/scopex" "$work/scopex-witness"
    rmdir -- "$work"
}
trap cleanup EXIT

export CGO_ENABLED=0
go build -o "$work/scopex" ./cmd/scopex
go build -o "$work/scopex-witness" ./cmd/scopex-witness
# go test also succeeds when the test was renamed or skipped, so look for its result.
status=0
result="$(SCOPEX_ANCHOR_E2E_BIN="$work" go test -v -count=1 -timeout=2m -run '^TestAnchorE2E$' ./internal/monitor 2>&1)" || status=$?
printf '%s\n' "$result"
[[ "$status" == 0 ]] || exit "$status"
grep -q '^--- PASS: TestAnchorE2E ' <<<"$result" || { printf '%s\n' 'TestAnchorE2E did not run.' >&2; exit 1; }
