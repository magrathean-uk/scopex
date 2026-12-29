#!/usr/bin/env bash
# Build every scopex libFuzzer target from the repository checkout (the directory above fuzz/).
# Works on linux/amd64 and linux/arm64. Needs Go, clang and, once, network access for the module
# cache (the Containerfile pre-fills it, so a build in that image needs none).
#
#   bash fuzz/hostman-build.sh                         # FZ=/work/fuzz-scopex by default
#   FZ=/path bash fuzz/hostman-build.sh [target...]    # exits with 2 if a named target does not exist
#
# Output: $FZ/bin/<target> (libFuzzer, Go coverage instrumentation, no sanitizer: the code is pure Go
# and ASan adds cost without finding anything in it) and $FZ/bin/<target>.asan (the same with
# clang's AddressSanitizer on the C glue and runtime; slower, kept for the ensemble and for
# triage of any crash that smells of memory trouble). Tools, caches and archives stay under $FZ.
# Idempotent; rerunning rebuilds only what changed (the Go build cache is kept in $FZ/build).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
FZ="${FZ:-/work/fuzz-scopex}"
export FZ

# Pinned: the version go.mod of the fuzz module requires for the testing shim.
GO118_FUZZ_BUILD="${GO118_FUZZ_BUILD:-v0.0.0-20250520111509-a70c2aa677fa}"

# target -> entry function in fuzz/harness/entry_fuzzbuild.go
targets=(
  "bundle_decode_verify FuzzBundleDecodeVerify"
  "scope_match FuzzScopeMatch"
  "pdfcarrier_extract FuzzPDFCarrierExtract"
  "extract FuzzExtract"
)
# Refuse an unknown name before anything is written: skipping it would leave an old binary, or none.
for wanted in "$@"; do
  known=
  for row in "${targets[@]}"; do [[ "${row%% *}" != "$wanted" ]] || known=1; done
  [[ -n "$known" ]] || { echo "no target named '$wanted'; the targets are: ${targets[*]%% *}" >&2; exit 2; }
done

mkdir -p "$FZ/bin" "$FZ/build" "$FZ/tools"
export GOCACHE="${GOCACHE:-$FZ/build/gocache}"
export GOFLAGS="${GOFLAGS:--p=${HOSTMAN_JOBS:-8}}"
export GOTOOLCHAIN=local
export CGO_ENABLED=1
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"
# $GOMODCACHE is left alone when set (the image provides one); otherwise it lives under $FZ.
export GOMODCACHE="${GOMODCACHE:-$FZ/build/gomod}"

want="$FZ/tools/go-118-fuzz-build"
if [[ ! -x "$want" || "$(cat "$FZ/tools/.version" 2>/dev/null)" != "$GO118_FUZZ_BUILD" ]]; then
  if [[ -x "${GO118_FUZZ_BUILD_BIN:-}" ]]; then   # the image ships a prebuilt copy: no network
    cp -f "$GO118_FUZZ_BUILD_BIN" "$want"
  else
    (cd "$FZ/tools" && GOBIN="$FZ/tools" GOFLAGS= go install "github.com/AdamKorcz/go-118-fuzz-build@$GO118_FUZZ_BUILD")
  fi
  echo "$GO118_FUZZ_BUILD" > "$FZ/tools/.version"
fi

cd "$repo/fuzz"
go vet ./... >/dev/null
for row in "${targets[@]}"; do
  read -r t fn <<< "$row"
  if (( $# > 0 )); then [[ " $* " == *" $t "* ]] || continue; fi
  for variant in plain asan; do
    san=coverage; flags=(-fsanitize=fuzzer); out="$FZ/bin/$t"
    if [[ $variant == asan ]]; then san=address; flags=(-fsanitize=fuzzer,address); out="$FZ/bin/$t.asan"; fi
    archive="$FZ/build/$t.$variant.a"
    "$want" -sanitizer "$san" -tags fuzzbuild -o "$archive" -func "$fn" github.com/magrathean-uk/scopex/fuzz/harness
    "$CC" -o "$out.tmp" "$archive" "${flags[@]}" -lpthread
    mv -f "$out.tmp" "$out"
    echo "built $out"
  done
done
ls -l "$FZ/bin"
