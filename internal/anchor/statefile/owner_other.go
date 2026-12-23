//go:build !unix

package statefile

import "os"

// GiveTo does nothing where files have no Unix owner.
func GiveTo(*os.File, string) {}
