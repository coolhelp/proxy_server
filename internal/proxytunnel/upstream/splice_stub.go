//go:build !linux
// +build !linux

package upstream

import (
	"net"
	"riptide/internal/request"
)

// trySplicePair is a placeholder for an OS‑specific zero‑copy splice
// implementation.  It returns false so the caller falls back to the portable
// io.CopyBuffer path.  A Linux‑specific version can be added in a separate
// file with the build tag `//go:build linux` to leverage unix.Splice.
func trySplicePair(_ *request.Request, _ net.Conn, _ net.Conn, _ *int64) bool {
	return false
}
