//go:build fuzzbuild

package harness

// go-118-fuzz-build rewrites the testing import of entry_fuzzbuild.go to this package, so the
// fuzz module must require it.
import _ "github.com/AdamKorcz/go-118-fuzz-build/testing"
