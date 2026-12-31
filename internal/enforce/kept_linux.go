//go:build linux

package enforce

import (
	"os"

	"golang.org/x/sys/unix"
)

// openKept holds a file or folder without reading it.
func openKept(path string) (*os.File, error) {
	return os.OpenFile(path, unix.O_PATH|unix.O_NOFOLLOW, 0)
}
