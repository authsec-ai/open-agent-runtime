//go:build !linux && !windows

package enforce

import (
	"os"
	"syscall"
)

// openKept: the file guard is Linux only; this is for the tests elsewhere.
func openKept(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
