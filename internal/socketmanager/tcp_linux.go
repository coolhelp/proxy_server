// tcp_linux.go
//go:build linux
// +build linux

package socketmanager

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// tunable parameters – override via build‑time flags or replace with config look‑ups
const (
	// Buffer sizes – 0 lets the kernel autotune (recommended)
	recvBufSize = 0 // bytes
	sendBufSize = 0 // bytes

	// TCP keep‑alive parameters (seconds)
	keepAliveIdle     = 300 // when to start probes (5 min)
	keepAliveInterval = 30  // interval between probes
	keepAliveCount    = 4   // probes before declaring dead

	// Low watermark for unsent data – reduces per‑socket queued memory
	notSentLowAt = 16 * 1024 // 16 KiB

	// Wake accept only when data is ready – saves a context switch per conn
	tcpDeferAccept = 5 // seconds; 0 disables
)

func setSocketOptions(fd uintptr) error {
	// Enable address reuse
	if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}

	// Enable port reuse (for multiple binds on the same port by different processes)
	if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		return err
	}

	// Optional: tune receive buffer (0 = kernel autotune)
	if recvBufSize > 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, recvBufSize); err != nil {
			return err
		}
	}

	// Optional: tune send buffer (0 = kernel autotune)
	if sendBufSize > 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, sendBufSize); err != nil {
			return err
		}
	}

	// Disable Nagle's algorithm for low-latency connections
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1); err != nil {
		return err
	}

	// Enable TCP keepalive
	if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); err != nil {
		return err
	}

	// Keep‑alive configuration – milder defaults to lower CPU/packet overhead
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_KEEPIDLE, keepAliveIdle); err != nil {
		return err
	}

	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_KEEPINTVL, keepAliveInterval); err != nil {
		return err
	}

	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_KEEPCNT, keepAliveCount); err != nil {
		return err
	}

	// Enable TCP Fast Open for faster connection establishment
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_FASTOPEN, 1); err != nil {
		return err
	}

	// Reduce memory footprint of write queues
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, notSentLowAt); err != nil {
		return err
	}

	// Defer accept until data is ready (saves one wake‑up)
	if tcpDeferAccept > 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, tcpDeferAccept); err != nil {
			return err
		}
	}

	// Remove invalid or redundant socket options
	// The following options are either invalid or not applicable:
	// - SO_BACKLOG: Backlog is set in listen(), not via setsockopt.
	// - TCP_FASTOPEN_BACKLOG: Setting backlog via TCP_FASTOPEN is not standard.
	// - TCP_DEFER_ACCEPT handled above and can be disabled via tcpDeferAccept = 0.

	return nil
}
