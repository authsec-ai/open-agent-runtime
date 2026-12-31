//go:build !linux && !darwin

package control

import "net"

// peerOf is unknown here: privileged ops are refused.
func peerOf(*net.UnixConn) Peer { return Peer{} }
