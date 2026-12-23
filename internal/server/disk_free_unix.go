//go:build linux || darwin

package server

import "syscall"

// freeBytes returns the space that an unprivileged process can still use on the
// file system of a folder.
func freeBytes(folder string) (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(folder, &stat); err != nil {
		return 0, err
	}
	return int64(stat.Bavail) * int64(stat.Bsize), nil
}
