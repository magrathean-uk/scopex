//go:build fuzzbuild

package harness

import "time"

// extractFail is off in the libFuzzer build. That binary carries Go coverage and compare hooks (a
// heap-allocated C string per string compare) and runs on loaded, pinned cores: a 65 KB invalid PDF that
// the plain build rejects in 30-260 ms takes 2-4 s here on an idle core and 5-8 s on a shared one, so a
// wall-clock cap of 5 s fired on perfectly ordinary inputs and Go's panic became "libFuzzer: deadly
// signal" (AIRR segment 2, stage 147f5916, 25 artefacts, all on one slow core; KNOWN-CRASHES #19). A real
// hang is still caught by libFuzzer's own -timeout (10 s, a timeout- artefact with a stack); the strict
// cap stays in the plain build, so `go test ./harness` replays hold every seed and regression to it.
const extractFail time.Duration = 0
