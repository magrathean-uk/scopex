//go:build unix

package mcpserver

import (
	"os"
	"syscall"
)

func openInput(root *os.Root, path string) (*os.File, error) {
	// A concurrent replacement by a FIFO must not block before the fstat.
	return root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
