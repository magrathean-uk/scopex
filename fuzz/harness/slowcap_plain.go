//go:build !fuzzbuild

package harness

import "time"

// extractFail is the strict per-input wall-clock cap, enforced in the uninstrumented build (go test).
const extractFail = 5 * time.Second
