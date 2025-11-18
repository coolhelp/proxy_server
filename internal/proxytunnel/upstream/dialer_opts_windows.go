//go:build windows
// +build windows

package upstream

import "syscall"

// Windows automatically allows port re-use for outbound sockets and the
// unix-specific syscalls we use elsewhere do not exist.  Provide a no-op
// implementation so the code compiles on this platform.
func controlReusePort(network, address string, c syscall.RawConn) error {
	return nil
}
