# scopex fuzz harnesses

Coverage-guided libFuzzer targets for linux/arm64 and linux/amd64. Go code is compiled to libFuzzer with
[go-118-fuzz-build](https://github.com/AdamKorcz/go-118-fuzz-build) (pinned in `hostman-build.sh`) and linked with clang.
Everything here is synthetic: throwaway keys, a throwaway log key, fixed times; no real grants or organisations.

`fuzz/` is a separate Go module (`github.com/magrathean-uk/scopex/fuzz`, `replace` to the repository root). That keeps
the go-118-fuzz-build shim out of the product `go.mod`, and the root checks (`go vet ./...`, `go test ./...`) do not see it.
`internal/` packages stay importable because the import paths share the repository prefix.

## Targets

| Target | Weight | Input | Oracle beyond "no crash" |
|---|---|---|---|
| `bundle_decode_verify` | 3 | raw bundle JSON | **Forgery oracle.** The oracle pins the throwaway log key and a passkey policy, and holds a universe of 7 really signed and logged bundles (`oracle/universe/`, from `gen`), one of them signed with a passkey. Any input that gets through `bundle.Decode` and `verify.Verify` far enough to authenticate (signatures, log proofs and bindings all accepted: the verdict carries untrusted text) must carry a grant byte-identical to one of the signed ones, with exactly that grant's signatures, organisation entry, key enrolments, issue entry, inclusion proofs and signed checkpoint. The verdict must state the logged assurance levels (domain-control only as idp-member, because no harness asks DNS) and the signed text, and for each of 11 concrete targets the status written down in `oracle/oracle.go`. Anything else is a finding: a `FORGERY:` message is a bypass, critical. |
| `scope_match` | 3 | target selector, exclusion selector and query, one on each line | A query that a second, plain reading of the scope rules (`oracle/scope.go`) finds covered by the exclusion, or not covered by the target, is never authorised. |
| `pdfcarrier_extract` | 3 | raw PDF | `Extract` returns inside 5 s in `go test` (its own context is 2 s; the libFuzzer build leaves hangs to libFuzzer's `-timeout`, see `harness/slowcap_fuzzbuild.go`), with a nil attachment on error and 1 byte to 2 MiB on success; whatever it extracts goes through the same forgery oracle; a bundle that decodes must survive `Build` then `Extract` byte for byte. |
| `extract` | 2 | raw PDF | Mirrors the existing `FuzzExtract` in `internal/pdfcarrier`: back inside the time budget. Kept as its own target because its cheaper path (no bundle checks) gives more executions per second. |

Caps (also in `harness/harness.go`): input size = libFuzzer `-max_len` from `campaign.tsv` (the extractor refuses over 4 MiB
on its own); per input the extractor runs under a 2 s context and `go test` fails an input that takes over 5 s (the libFuzzer build does not, only libFuzzer's `-timeout`, because instrumented and on a loaded core it is 20 to 60 times slower);
libFuzzer `-timeout=10 -rss_limit_mb=2048`. No network, no file writes, no state between inputs (the pinned key and the
signed universe are read-only). `pdfcarrier.Extract` recovers panics from the PDF library by design (an invalid carrier,
not a crash), so a panic inside pdfcpu is not visible to libFuzzer; stack overflow, OOM and hangs are.

Why the oracle is built this way: signatures and the log guard the same grant, so a changed grant is still refused when one
of the two no longer works. Comparing the grant alone would therefore notice only a verifier that has lost both. That is why
the oracle also compares the evidence: without the signature check a broken signature would authenticate, and without the
proof check an edited log entry would, and either one is reported. A clean campaign shows that no such input was found, not
that there is none. Three things may differ from the signed bundle, because nothing signs them: the order of signatures and
keys, the material for witnesses, timestamps and identity, and a key revocation that is left out. The last one changes the
warnings, never the status.

`go test` adds what a campaign cannot see. `harness/harness_test.go` holds the expected status and reason of every bundle seed,
so that a tampered bundle has to be refused by the check meant for it and not by a later one. It holds the same for
`dishonest/`: bundles with genuine signatures, proofs and checkpoint from a log whose entries do not fit the grant, each wrong
in one respect (the entry of another organisation or grant, a wrong order or time, a key revoked before the issue).
`oracle/oracle_test.go` checks genuine bundles outside their window, outside their hours and without a passkey policy, and hands
the oracle what a verifier with one missing check would let through. The expected status of each universe bundle for each
target is written by hand; the oracle panics at start-up if the verifier disagrees.

The universe also includes bundles with a revoked key, a key of the level domain-control, two signers, a passkey, URL/CIDR/cloud/app selectors, business hours
and exclusions, so the interesting verifier branches (selector matching, revocation, assurance) are reachable from the seeds.

## Layout

- `harness/`: target functions (`harness.go`), libFuzzer entry points (`entry_fuzzbuild.go`, build tag `fuzzbuild`), a `go
  test` replay of every seed and every regression file (`harness_test.go`, tag `!fuzzbuild`).
- `oracle/`: the forgery oracle (`oracle.go`), the scope oracle (`scope.go`), tests proving that both flag what they should,
  and the signed universe. `fixture/`: constants shared with the generator.
- `gen/`: `(cd fuzz && go run ./gen ..)` from the repository root rewrites `oracle/universe/`, `dishonest/` and `seeds/`, with the same bytes
  each time (`carrier.go` takes the PDF library's random object order and file identifier out). It checks that its golden
  bundle equals `testdata/golden/bundle.json`, that every universe bundle authenticates and that the genuine carriers give
  their bundle back. Only then does it replace the folders, by renaming finished ones, so a run that fails leaves the previous
  set as it was. Ctrl-C and SIGTERM restore any folders already swapped. If the process is forcibly killed between
  renames, it can leave a folder `fuzz/.gen-*` with the previous files in its `old/`. A new bundle, bundle seed or scope seed needs an expected answer in `oracle/oracle.go` or
  `harness/harness_test.go`. Regenerate whenever a wire format or the golden file changes;
  the oracle panics at start-up when a universe bundle no longer authenticates.
- `seeds/<target>/`: bundles (universe, near-valid single-field tampering, signatures that the genuine key made for something
  else or at another site, schema probes), scope inputs and PDFs (carriers
  written by the repo's own `pdfcarrier.Build` for each universe bundle, carriers of tampered bundles, truncated, trailing
  junk, junk prefix, a hand-built object-stream/xref-stream rewrite, a hand-built incremental update, minimal trailers). No real PDFs.
- `dishonest/`: bundles that the throwaway log key signed although the log is wrong. Never add them to a corpus: a fuzzer that
  leaves out a revocation, for example, can make one valid, and the oracle would report a forgery that needed the log key.
- `dicts/<target>.dict`: JSON member names, enum values and edge strings for the bundle; selector and path fragments for the
  scope; PDF keywords for the carriers.
- `campaign.tsv`: `target`, harness weight, `max_len`, `timeout_s`, `rss_mb`. The weight is a relative share of the
  cores, not a core count: 3 for a target with a security-relevant oracle, 2 for a reachable but simpler one.
- `hostman-build.sh`, `smoke.sh`, `Containerfile`.
- `regressions/<target>/`: crash inputs of fixed findings (empty until one is fixed); replayed by `go test ./harness`.

## Build and run

```
bash fuzz/hostman-build.sh                       # FZ=/work/fuzz-scopex; binaries in $FZ/bin
FZ=/work/fuzz-scopex bash fuzz/smoke.sh          # 60 s per target and variant on CPUs 0,1 (SMOKE_SECONDS, SMOKE_CPUS)
```

Both scripts take target names to run only those, and exit with 2 for a name that does not exist.

`smoke.sh` runs every target even after a crash, and exits with 1 if a target was missing, returned an error or left a crash
file. It never deletes crash files: the next run first moves them to `$FZ/smoke/<variant>/<target>.crashes-<time>.*`.

`$FZ/bin/<target>` is the plain libFuzzer build (Go coverage instrumentation, no sanitizer: pure Go, so ASan adds cost and
no finds), `$FZ/bin/<target>.asan` links the same archive with clang's AddressSanitizer for the ensemble and for triage.
By hand, with the corpus and the crash files in folders outside the checkout:

```
export FZ=/work/fuzz-scopex
mkdir -p "$FZ/corpus" "$FZ/crashes"
$FZ/bin/bundle_decode_verify "$FZ/corpus" fuzz/seeds/bundle_decode_verify -dict=fuzz/dicts/bundle_decode_verify.dict \
  -max_len=65536 -timeout=10 -rss_limit_mb=2048 -artifact_prefix="$FZ/crashes/"
```

`-use_value_profile=1` is a runtime flag that no script here sets; add it by hand, for example for half of the workers.

Self-test of the crash path in a built binary: `SCOPEX_FUZZ_SELFTEST=forge:cloud-app.json $FZ/bin/bundle_decode_verify
-artifact_prefix=/tmp/ fuzz/seeds/bundle_decode_verify` must die with `FORGERY: authenticated a grant that was never signed`
and write a `crash-*` file (the variable removes that universe bundle from the oracle's signed set; `forge:golden.json`
does the same for the PDF targets).

Quick local check without clang: `cd fuzz && go test ./...` replays all seeds through every oracle;
`go test ./harness -fuzz FuzzBundleDecodeVerify` runs Go's own engine (inside `fuzz/`). That engine writes a failing
input to `fuzz/harness/testdata/fuzz/`; move it out of the checkout before you commit anything.

Image: `fuzz/Containerfile` (Ubuntu 26.10, Go 1.27.5 pinned by checksum for amd64 and arm64, clang 22, module cache and a
prebuilt go-118-fuzz-build, no network at build time).

## Reproduce a crash

```
$FZ/bin/<target> path/to/crash-file                # libFuzzer reproduces and prints the panic and stack
cp crash-file fuzz/regressions/<target>/<name>     # after the fix; `cd fuzz && go test ./harness` replays it
```
An input goes into `fuzz/regressions/` only together with its fix.

Triage: oracle violations by meaning (a `FORGERY:` or `SCOPE:` message is critical and stays private), slow inputs
against the cap first, panics outside the oracle as ordinary crashes. Minimise with `-minimize_crash=1`.

## `libFuzzer: deadly signal` without a reproducing input

libFuzzer installs its signal handlers without `SA_ONSTACK`, so its timer signal could run on the small stack of the fuzz
goroutine and overwrite heap memory, which ended in crashes that no input reproduced. `harness/signals_fuzzbuild.go` adds
the flag to those handlers before the first input runs, so triage a deadly signal like any other crash.
