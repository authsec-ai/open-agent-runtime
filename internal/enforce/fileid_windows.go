package enforce

import "os"

func fileID(os.FileInfo) string { return "" }

func rootOnly(string, os.FileInfo) bool { return false }
