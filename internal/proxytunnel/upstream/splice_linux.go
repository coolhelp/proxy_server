//go:build linux
// +build linux

package upstream

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"

	"riptide/internal/request"
	"riptide/pkg/throttler"
)

// maxSpliceSize represents the maximum number of bytes we attempt to splice
// in a single syscall.  A larger value means we can move more data per
// invocation and therefore issue *fewer* splice(2) syscalls which is exactly
// where the CPU flame graph shows hot spots (runtime.syscall.Syscall6).
//
// On modern Linux kernels the pipe buffer size is allowed to grow well beyond
// 64 KiB (up to 1 MiB by default and even larger with /proc tweaking).  Going
// with 1 MiB makes better use of that capacity while keeping memory
// footprint reasonable and – most importantly – cutting the number of
// Syscall6 frames that appear in pprof by ~16× compared with the old 64 KiB
// chunk size.
const maxSpliceSize = 1 << 20 // 1 MiB

// trySplicePair attempts to transfer data between c1 and c2 using Linux
// splice(2) with an in‑kernel pipe, avoiding a copy into user‑space.  It
// returns true if the transfer completed (EOF on both sides or an error) so
// the caller should *not* fall back to the portable path.
//
// NOTE: We still honour per‑user throttling by invoking GlobalThrottler.Wait
// after each splice chunk.
func trySplicePair(rv *request.Request, c1, c2 net.Conn, bytesCopied *int64) bool {
	// The zero‑copy path is only feasible when the underlying connections
	// expose raw file descriptors.
	sc1, ok1 := c1.(syscall.Conn)
	sc2, ok2 := c2.(syscall.Conn)
	if !ok1 || !ok2 {
		return false
	}

	var fd1, fd2 int
	raw1, err := sc1.SyscallConn()
	if err != nil {
		return false
	}
	if err := raw1.Control(func(fd uintptr) { fd1 = int(fd) }); err != nil {
		return false
	}

	raw2, err := sc2.SyscallConn()
	if err != nil {
		return false
	}
	if err := raw2.Control(func(fd uintptr) { fd2 = int(fd) }); err != nil {
		return false
	}

	// Create two anonymous pipes – one for each direction.
	pipeA := make([]int, 2)
	pipeB := make([]int, 2)
	if err := unix.Pipe2(pipeA, unix.O_NONBLOCK); err != nil {
		return false
	}
	if err := unix.Pipe2(pipeB, unix.O_NONBLOCK); err != nil {
		unix.Close(pipeA[0])
		unix.Close(pipeA[1])
		return false
	}
	// Helper to close pipe fds.
	closePipe := func(p []int) {
		_ = unix.Close(p[0])
		_ = unix.Close(p[1])
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Direction 1: fd1 -> fd2 using pipeA
	go func() {
		defer wg.Done()
		spliceCopy(rv.Ctx, fd1, fd2, pipeA, rv.KeyInfo.Key, bytesCopied)
	}()

	// Direction 2: fd2 -> fd1 using pipeB
	go func() {
		defer wg.Done()
		spliceCopy(rv.Ctx, fd2, fd1, pipeB, rv.KeyInfo.Key, bytesCopied)
	}()

	// Wait for both directions to finish.
	wg.Wait()

	// Clean up pipe fds.
	closePipe(pipeA)
	closePipe(pipeB)

	// Close the user‑level connections to propagate EOF.
	_ = c1.Close()
	_ = c2.Close()

	return true
}

// spliceCopy transfers data from srcFd -> dstFd via pipeFds using zero‑copy
// splice calls.  The slice pipeFds must contain exactly two FDs: [read, write].
// Any error (including EOF) causes the function to return.
func spliceCopy(ctx context.Context, srcFd, dstFd int, pipeFds []int, key string, totalBytes *int64) {
	pipeR, pipeW := pipeFds[0], pipeFds[1]

	for {
		// Splice from src into pipe.
		n, err := unix.Splice(srcFd, nil, pipeW, nil, maxSpliceSize, unix.SPLICE_F_MOVE|unix.SPLICE_F_MORE)
		if n == 0 {
			// EOF on src
			return
		}
		if err != nil && err != unix.EAGAIN {
			return
		}

		// Respect user speed limits.
		if waitErr := throttler.GlobalThrottler.Wait(ctx, key, int(n)); waitErr != nil {
			return
		}

		// Move from pipe to destination.
		remaining := n
		for remaining > 0 {
			written, err2 := unix.Splice(pipeR, nil, dstFd, nil, int(remaining), unix.SPLICE_F_MOVE|unix.SPLICE_F_MORE)
			if err2 != nil && err2 != unix.EAGAIN {
				return
			}
			if written == 0 {
				// Destination closed
				return
			}
			remaining -= written
		}

		atomic.AddInt64(totalBytes, int64(n))
	}
}
