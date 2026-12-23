//go:build !unix

package server

import "io/fs"

// trustedOwner is not asked on Windows, which has no such file modes.
func trustedOwner(fs.FileInfo) bool { return false }
