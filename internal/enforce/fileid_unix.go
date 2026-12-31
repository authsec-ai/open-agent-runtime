//go:build !windows

package enforce

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// fileID tells a file from another that takes its place.
func fileID(st os.FileInfo) string {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", s.Dev, s.Ino)
	}
	return ""
}

// isNode reports whether a file has this inode number.
func isNode(st os.FileInfo, ino uint64) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && uint64(s.Ino) == ino
}

// deleted reports whether an open file has no name left (or, on a network
// filesystem, is no longer there).
func deleted(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return errors.Is(err, syscall.ESTALE)
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 0
}

// rootOnly reports whether only root can have made this directory entry: it
// is root's, in a folder of root's that no one else can write.
func rootOnly(path string, st os.FileInfo) bool {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	d, ok2 := dir.Sys().(*syscall.Stat_t)
	return ok && ok2 && s.Uid == 0 && d.Uid == 0 && dir.Mode().Perm()&0o022 == 0
}
