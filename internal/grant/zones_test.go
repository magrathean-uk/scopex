package grant

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The archive, its release and its checksum have to change together. Run
// update-zoneinfo.sh, which writes all three.
func TestTimeZoneArchive(t *testing.T) {
	sum := sha256.Sum256([]byte(zoneArchive))
	if got := hex.EncodeToString(sum[:]); got != zoneArchiveSHA256 {
		t.Errorf("zoneinfo.zip has checksum %s, which does not belong to release %s", got, TimeZoneRelease)
	}
	if len(zoneFiles()) == 0 {
		t.Fatal("no time zones")
	}
	for name := range zoneFiles() {
		if _, ok := Location(name); !ok {
			t.Errorf("cannot load %s", name)
		}
		if !zoneName.MatchString(name) {
			t.Errorf("a grant cannot name %s", name)
		}
	}
}

// A machine's own time zone files must not make a name valid.
func TestLocationNeedsExactName(t *testing.T) {
	for _, name := range []string{"", "Local", "europe/london", "EUROPE/LONDON", "posix/Europe/London",
		"right/Europe/London", "../zoneinfo/Europe/London", "/usr/share/zoneinfo/UTC", "Europe/"} {
		if _, ok := Location(name); ok {
			t.Errorf("accepted %q", name)
		}
	}
}
