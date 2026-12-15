# scopex fuzz harnesses

Coverage-guided libFuzzer targets for the December 2026 campaign (AIRR Isambard-AI, aarch64; built and smoked on
hostman, x86). Go code is compiled to libFuzzer with
[go-118-fuzz-build](https://github.com/AdamKorcz/go-118-fuzz-build) (pinned in `hostman-build.sh`) and linked with clang.
Everything here is synthetic: throwaway keys, a throwaway log key, fixed times; no real grants or organisations.

`fuzz/` is a separate Go module (`github.com/magrathean-uk/scopex/fuzz`, `replace` to the repository root). That keeps
the go-118-fuzz-build shim out of the product `go.mod`, and the root lanes (`lane lint`, `lane test`) do not see it.
`internal/` packages stay importable because the import paths share the repository prefix.

## Targets

| Target | Weight | Input | Oracle beyond "no crash" |
|---|---|---|---|
| `bundle_decode_verify` | 3 | raw bundle JSON | **Forgery oracle.** The oracle pins the throwaway log key and holds a universe of 5 really signed and logged bundles (`oracle/universe/`, from `gen`). Any input that gets through `bundle.Decode` and `verify.Verify` far enough to authenticate (signatures, log proofs and bindings all accepted: the verdict carries untrusted text) must carry a grant byte-identical to one of the signed ones, with that grant's signer set and verdict text. For each of 8 concrete targets the verdict may not be authorising (`valid`, `valid-with-warnings`) where the pristine bundle's is not. Anything else is a finding: signature bypass, critical. |
| `pdfcarrier_extract` | 3 | raw PDF | `Extract` returns inside 5 s in `go test` (its own context is 2 s; the libFuzzer build leaves hangs to libFuzzer's `-timeout`, see `harness/slowcap_fuzzbuild.go`), with a nil attachment on error and 1 byte to 2 MiB on success; whatever it extracts goes through the same forgery oracle; a bundle that decodes must survive `Build` then `Extract` byte for byte. |
| `extract` | 2 | raw PDF | Mirrors the existing `FuzzExtract` in `internal/pdfcarrier`: back inside the time budget. Kept as its own target because the plan lists it and its cheaper path (no bundle checks) gives more executions per second. |

Caps (also in `harness/harness.go`): input size = libFuzzer `-max_len` from `campaign.tsv` (the extractor refuses over 4 MiB
on its own); per input the extractor runs under a 2 s context and `go test` fails an input that takes over 5 s (the instrumented libFuzzer build does not, only libFuzzer's `-timeout`);
libFuzzer `-timeout=10 -rss_limit_mb=2048`. No network, no file writes, no state between inputs (the pinned key and the
signed universe are read-only). `pdfcarrier.Extract` recovers panics from the PDF library by design (an invalid carrier,
not a crash), so a panic inside pdfcpu is not visible to libFuzzer; stack overflow, OOM and hangs are.

Why the oracle is built this way: bundle-level mutation of signed fields makes the signature fail, so a forgery needs a
decoder or verifier bug. The universe also includes bundles with revoked keys, two signers, URL/CIDR/cloud/app selectors,
business hours and exclusions, so the interesting verifier branches (selector matching, revocation, assurance) are
reachable from the seeds. Omitting unsigned log evidence such as a key revocation proof legitimately changes warnings;
the oracle compares only the authorising-or-not status, never the warning set.

## Layout

- `harness/`: target functions (`harness.go`), libFuzzer entry points (`entry_fuzzbuild.go`, build tag `fuzzbuild`), a `go
  test` replay of every seed and every regression file (`harness_test.go`, tag `!fuzzbuild`).
- `oracle/`: the forgery oracle (`oracle.go`, with tests proving it flags a forged grant and a wrong signer set) and the
  signed universe. `fixture/`: constants shared with the generator.
- `gen/`: `go run ./gen ..` (inside `fuzz/`) rewrites `oracle/universe/` and `seeds/` deterministically. It checks that
  its golden bundle equals `testdata/golden/bundle.json`. Regenerate whenever a wire format or the golden file changes;
  the oracle panics at start-up when a universe bundle no longer authenticates.
- `seeds/<target>/`: bundles (universe, near-valid single-field tampering of two of them, schema probes) and PDFs (carriers
  written by the repo's own `pdfcarrier.Build` for each universe bundle, carriers of tampered bundles, truncated, trailing
  junk, junk prefix, an object-stream/xref-stream rewrite, a hand-built incremental update, minimal trailers). No real PDFs.
- `dicts/<target>.dict`: JSON member names, enum values and edge strings for the bundle; PDF keywords for the carriers.
- `campaign.tsv`: `target`, harness weight (plan section 3.5), `max_len`, `timeout_s`, `rss_mb`. The AIRR kit uses the second
  column as a weight inside the project's share.
- `hostman-build.sh`, `smoke.sh`, `Containerfile`.
- `regressions/<target>/`: crash inputs of fixed findings (empty until one is fixed); replayed by `go test ./harness`.

## Build and run

```
bash fuzz/hostman-build.sh                       # FZ=/work/fuzz-scopex; binaries in $FZ/bin
FZ=/work/fuzz-scopex bash fuzz/smoke.sh          # 60 s per target and variant on CPUs 0,1 (SMOKE_SECONDS, SMOKE_CPUS)
```

`$FZ/bin/<target>` is the plain libFuzzer build (Go coverage instrumentation, no sanitizer: pure Go, so ASan adds cost and
no finds), `$FZ/bin/<target>.asan` links the same archive with clang's AddressSanitizer for the ensemble and for triage.
By hand: `$FZ/bin/bundle_decode_verify corpus/ fuzz/seeds/bundle_decode_verify -dict=fuzz/dicts/bundle_decode_verify.dict
-max_len=65536 -timeout=10 -rss_limit_mb=2048`. `-use_value_profile=1` is a runtime flag; the plan's "half with value
profile" for Go needs the kit to pass it to half of the workers (the kit passes the flags from `campaign.tsv` only).

Self-test of the crash path in a built binary: `SCOPEX_FUZZ_SELFTEST=forge:cloud-app.json $FZ/bin/bundle_decode_verify
-artifact_prefix=/tmp/ fuzz/seeds/bundle_decode_verify` must die with `FORGERY: authenticated a grant that was never signed`
and write a `crash-*` file (the variable removes that universe bundle from the oracle's signed set; `forge:golden.json`
does the same for the PDF targets). Proven on hostman, 8 December 2026.

Quick local check without clang: `cd fuzz && go test ./...` replays all seeds through every oracle;
`go test ./harness -fuzz FuzzBundleDecodeVerify` runs Go's own engine.

Image: `fuzz/Containerfile` (Ubuntu 24.04, Go 1.27.4 pinned by checksum for amd64 and arm64, clang 18, module cache and a
prebuilt go-118-fuzz-build, no network at build time). Kit manifest row: `scopex <share> containerfile:scopex/fuzz/Containerfile scopex`.

## Reproduce a crash

```
$FZ/bin/<target> path/to/crash-file                # libFuzzer reproduces and prints the panic and stack
cp crash-file fuzz/regressions/<target>/<name>     # after the fix; `cd fuzz && go test ./harness` replays it
```
Triage per the plan: oracle violations by meaning (a `FORGERY:` message is critical and stays private), slow inputs
against the cap first, panics outside the oracle as ordinary crashes. Minimise with `-minimize_crash=1`.

## Campaign observation (AIRR smoke, 9 Dec 2026, linux/arm64)

`pdfcarrier_extract` ended 7 chunks with `libFuzzer: deadly signal` whose only frame is `runtime.raise` (a Go fatal error; the
worker runs with `-close_fd_mask=3`, so the message is lost). All came from one worker, and none of the artefacts reproduces when
replayed. Not guarded, no root cause yet; listed as #16 in `/Users/bolyki/dev/records/fuzzing/KNOWN-CRASHES.md`.
