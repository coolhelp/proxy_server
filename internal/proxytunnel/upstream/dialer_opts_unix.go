//go:build !windows
// +build !windows

package upstream

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// controlReusePort is passed to net.Dialer.Control so that every outbound
// connection is created with SO_REUSEADDR / SO_REUSEPORT enabled and with
// linger set to 0.  This allows the kernel to immediately recycle local ports
// from sockets that end up in the TIME_WAIT state which is crucial when
// riptide handles tens of thousands of short-lived connections per second.
func controlReusePort(network, address string, c syscall.RawConn) error {
	var innerErr error
	if err := c.Control(func(fd uintptr) {
		// Allow re-binding to the same <src ip, src port, dst ip, dst port>
		// tuple that is stuck in TIME_WAIT.
		if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
			innerErr = e
			return
		}
		// On the majority of modern kernels SO_REUSEPORT provides the same
		// behaviour for outbound sockets and additionally improves multi-core
		// scaling for listeners.  We enable it defensively – if the platform
		// doesn't support it the call will just error which we silently ignore.
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)

		// Setting linger to zero ensures the socket does not remain in
		// FIN_WAIT2 on close which would further consume local ports.
		l := &unix.Linger{Onoff: 1, Linger: 0}
		_ = unix.SetsockoptLinger(int(fd), unix.SOL_SOCKET, unix.SO_LINGER, l)
	}); err != nil {
		return err
	}
	return innerErr
}
