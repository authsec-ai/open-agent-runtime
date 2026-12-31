package enforce

import (
	"errors"
	"os"
)

func fileID(os.FileInfo) string { return "" }

func openKept(string) (*os.File, error) { return nil, errors.ErrUnsupported }

func isNode(os.FileInfo, uint64) bool { return false }

func deleted(*os.File) bool { return true }

func rootOnly(string, os.FileInfo) bool { return false }
