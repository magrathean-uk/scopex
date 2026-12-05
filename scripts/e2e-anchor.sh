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
SCOPEX_ANCHOR_E2E_BIN="$work" go test -count=1 -timeout=2m -run '^TestAnchorE2E$' ./internal/monitor
