//go:build unix

package server

import (
	"io/fs"
	"os"
	"syscall"
)

// trustedOwner reports whether a file belongs to root or to the user this
// process runs as. An owner that cannot be read is not trusted.
func trustedOwner(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}
