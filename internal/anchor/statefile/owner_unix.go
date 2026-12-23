//go:build unix

package statefile

import (
	"os"
	"syscall"
)

// GiveTo hands a new file to the owner of like when root made it. Otherwise one
// command run as root would lock out the user whose files these are. It is an
// attempt only: the record matters more than its owner, and a user who cannot
// read it is told so.
func GiveTo(file *os.File, like string) {
	if os.Geteuid() != 0 {
		return
	}
	info, err := os.Lstat(like)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = file.Chown(int(stat.Uid), int(stat.Gid))
	}
}
