// Package fixture holds the constants shared by the generator and the oracle.
package fixture

import "time"

// LogOrigin is the origin of the throwaway transparency log that signs every universe checkpoint.
const LogOrigin = "log.example.test/scopex"

// Time is the verification time of every harness: inside the window of every universe grant.
var Time = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
