package upstream

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"riptide/internal/acl/keystore"
	"riptide/internal/config"
	"riptide/internal/logging"
	"riptide/internal/proxytunnel/utils"
	"riptide/internal/request"
	"riptide/internal/tracker"
	"riptide/internal/upstreamselector"
	"riptide/pkg/throttler"

	"go.uber.org/zap"
	"golang.org/x/net/proxy"
)

const (
	globalTimeout      = 20 * time.Second
	tcpKeepAlivePeriod = 30 * time.Second
	readTimeout        = 45 * time.Second
	writeTimeout       = 45 * time.Second
	bufferSize         = 8 * 1024 // 8 KB fixed buffer for data path
)

var (
	sourceIPs     []net.IP
	srcIPIndex    uint64
	sourceIPsOnce sync.Once
)

// Fixed-size buffer pool used by the bidirectional data path
var bufferPool = sync.Pool{New: func() interface{} { b := make([]byte, bufferSize); return &b }}

// Header buffer pool for HTTP response headers - prevents per-request allocations
var headerBufferPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 0, 4096)
		return &buf
	},
}

// pooledSlice carries a pointer to the pooled buffer and the used length
type pooledSlice struct {
	p *[]byte
	n int
}

// ---------------------------------------------------------------------------
// Source-IP selection for outbound connections
// ---------------------------------------------------------------------------

// loadSourceIPs parses the list only once after the configuration has been loaded.
func loadSourceIPs() {
	sourceIPsOnce.Do(func() {
		if config.Cfg != nil {
			for _, s := range config.Cfg.Server.SourceIPs {
				if ip := net.ParseIP(s); ip != nil {
					sourceIPs = append(sourceIPs, ip)
				}
			}
		}
		// Fallback: allow empty slice which signals "no binding"
	})
}

// nextSourceIP returns the next configured source IP, or nil if none configured.
func nextSourceIP() net.IP {
	loadSourceIPs()
	if len(sourceIPs) == 0 {
		return nil
	}
	idx := atomic.AddUint64(&srcIPIndex, 1)
	return sourceIPs[idx%uint64(len(sourceIPs))]
}

// newDialer builds a net.Dialer with keep-alive etc. and binds it to the next
// source IP if one is configured.
func newDialer() *net.Dialer {
	ip := nextSourceIP()
	d := &net.Dialer{
		KeepAlive: tcpKeepAlivePeriod,
		// Ensure sockets are created with SO_REUSEADDR / SO_REUSEPORT so we
		// can very quickly recycle local ports that linger in TIME_WAIT when
		// operating at very high connection rates.
		Control: controlReusePort,
	}
	if ip != nil {
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return d
}

// No explicit rand.Seed needed: since Go 1.20 the global RNG is
// automatically seeded with a cryptographically-secure value at startup.

// HandleRequestUpstream applies concurrency limits and sets up the counting/tracking connection.
func HandleRequestUpstream(rv *request.Request) error {
	trackedConn := tracker.CreateCountingConn(rv.Conn, rv)
	defer trackedConn.Close()
	rv.Conn = trackedConn

	return establishUpstreamConnection(rv)
}

func establishUpstreamConnection(rv *request.Request) error {
	rv.FullRequest.Host = rv.Host
	if err := upstreamselector.ComputeUpstreamProxy(rv); err != nil {
		return err
	}
	proxyConn, err := connectToUpstream(rv)
	if err != nil {
		return err
	}
	defer proxyConn.Conn.Close()
	return manageProxyConnection(rv, proxyConn)
}

// Optimize TCP connection with zero-copy support
func optimizeTCPConn(conn net.Conn) {
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(tcpKeepAlivePeriod)
		// Set TCP options for zero-copy
		tcpConn.SetNoDelay(true) // Disable Nagle's algorithm
	}
}

func connectToUpstream(rv *request.Request) (request.ProxyConn, error) {
	ctx, cancel := context.WithTimeout(rv.Ctx, globalTimeout)
	defer cancel()

	proxyAddress := fmt.Sprintf("%s:%d", rv.UpstreamProxy.IP, rv.UpstreamProxy.Port)
	var (
		conn net.Conn
		err  error
	)

	if rv.UpstreamProxy.Socks5 {
		conn, err = dialViaSocks5(ctx, proxyAddress, rv)
	} else {
		// Use a default dialer; let the kernel pick a suitable source IP.
		// Binding to the client's remote IP (rv.Conn.LocalAddr()) is incorrect and
		// can lead to connection timeouts because that address does not belong to
		// the proxy server itself.  We therefore omit LocalAddr here so the
		// operating system selects a valid local interface automatically.
		conn, err = newDialer().DialContext(ctx, "tcp", proxyAddress)
	}
	if err != nil {
		return request.ProxyConn{}, fmt.Errorf("failed to dial upstream: %v", err)
	}

	optimizeTCPConn(conn)
	return request.ProxyConn{Conn: conn}, nil
}

func dialViaSocks5(ctx context.Context, proxyAddress string, rv *request.Request) (net.Conn, error) {
	// Respect caller cancellation *and* set sensible timeouts while establishing
	// the TCP connection to the SOCKS5 proxy as well as the subsequent SOCKS
	// handshake.  The x/net/proxy package does not expose a DialContext-aware
	// API, so we run the blocking Dial call in a separate goroutine and race it
	// against ctx.Done().

	if err := ctx.Err(); err != nil {
		return nil, err // context already cancelled
	}

	auth := &proxy.Auth{
		User:     rv.UpstreamProxy.Username,
		Password: rv.UpstreamProxy.Password,
	}

	bd := newDialer()
	bd.Timeout = globalTimeout
	baseDialer := bd

	proxyDialer, err := proxy.SOCKS5("tcp", proxyAddress, auth, baseDialer)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 dialer error: %v", err)
	}

	// Ensure rv.Host carries an explicit port – default to 80 for plain HTTP.
	if _, _, err := net.SplitHostPort(rv.Host); err != nil {
		rv.Host = net.JoinHostPort(rv.Host, "80")
	}

	// Perform the potentially long-running SOCKS5 dial in a goroutine so we can
	// honour ctx cancellation.
	type dialResult struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan dialResult, 1)
	go func() {
		c, e := proxyDialer.Dial("tcp", rv.Host)
		resCh <- dialResult{c, e}
	}()

	select {
	case <-ctx.Done():
		// Context cancelled; ensure any late dial result is drained and the
		// connection (if established) is closed to avoid leaks.
		go func() {
			if res := <-resCh; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-resCh:
		return res.conn, res.err
	}
}

func manageProxyConnection(rv *request.Request, proxyConn request.ProxyConn) error {
	if rv.Type == "http" {
		return handleHTTPProxy(rv, proxyConn)
	}
	return handleSocksProxy(rv, proxyConn)
}

func handleHTTPProxy(rv *request.Request, proxyConn request.ProxyConn) error {
	if rv.UpstreamProxy.Socks5 {
		if rv.RawRequest.Method == http.MethodConnect {
			return handleHTTPSOverSocks5(rv, proxyConn)
		}
		return handleHTTPOverSocks5(rv, proxyConn)
	}
	if rv.RawRequest.Method == http.MethodConnect {
		return handleHTTPSOverHTTP(rv, proxyConn)
	}
	return handleHTTPOverHTTP(rv, proxyConn)
}

func handleSocksProxy(rv *request.Request, proxyConn request.ProxyConn) error {
	if rv.UpstreamProxy.Socks5 {
		return handleSocks5OverSocks5(rv, proxyConn)
	}
	return handleSocks5OverHTTP(rv, proxyConn)
}

func handleHTTPSOverSocks5(rv *request.Request, conn request.ProxyConn) error {
	const response = "HTTP/1.1 200 OK\r\n\r\n"
	if _, err := writeAllWithThrottleAndCount(rv.Ctx, rv.Conn, []byte(response), &rv.FullRequest.Bytes, rv.KeyInfo.Key); err != nil {
		return fmt.Errorf("error writing to client: %v", err)
	}
	return tlsPreflightAndCopy(rv, rv.Conn, conn.Conn)
}

func handleHTTPOverSocks5(rv *request.Request, proxyConn request.ProxyConn) error {
	cw := &zeroCopyWriter{
		Conn:       proxyConn.Conn,
		TotalBytes: &rv.FullRequest.Bytes,
		Key:        rv.KeyInfo.Key,
		Ctx:        rv.Ctx,
	}
	if err := rv.RawRequest.WriteProxy(cw); err != nil {
		return fmt.Errorf("error writing proxy request: %v", err)
	}
	// After proxying the HTTP request, pipe response back to client normally
	bidirectionalDataCopy(rv, proxyConn.Conn, rv.Conn, &rv.FullRequest.Bytes)
	return nil
}

func handleHTTPOverHTTP(rv *request.Request, proxyConn request.ProxyConn) error {
	setProxyAuthHeaders(rv)

	cw := &zeroCopyWriter{
		Conn:       proxyConn.Conn,
		TotalBytes: &rv.FullRequest.Bytes,
		Key:        rv.KeyInfo.Key,
		Ctx:        rv.Ctx,
	}
	if err := rv.RawRequest.WriteProxy(cw); err != nil {
		return fmt.Errorf("error writing proxy request: %v", err)
	}

	response, err := waitForProxyResponse(rv.Ctx, proxyConn.Conn, rv.RawRequest)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return writeResponseToClient(rv, response)
}

func handleHTTPSOverHTTP(rv *request.Request, proxyConn request.ProxyConn) error {
	if err := sendConnectRequest(proxyConn, rv); err != nil {
		return err
	}
	response, err := waitForProxyResponse(rv.Ctx, proxyConn.Conn, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("CONNECT response error: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("non-200 status: %d", response.StatusCode)
	}

	const okResponse = "HTTP/1.1 200 OK\r\n\r\n"
	if _, err := writeAllWithThrottleAndCount(rv.Ctx, rv.Conn, []byte(okResponse), &rv.FullRequest.Bytes, rv.KeyInfo.Key); err != nil {
		return fmt.Errorf("client write error: %v", err)
	}
	return tlsPreflightAndCopy(rv, rv.Conn, proxyConn.Conn)
}

func handleSocks5OverHTTP(rv *request.Request, conn request.ProxyConn) error {
	if err := sendConnectRequest(conn, rv); err != nil {
		return err
	}
	response, err := waitForProxyResponse(rv.Ctx, conn.Conn, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("CONNECT response error: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("non-200 status: %d", response.StatusCode)
	}

	tcpAddr := conn.Conn.LocalAddr().(*net.TCPAddr)
	utils.SetIPZone(tcpAddr)

	socks5Response := utils.CreateSocks5Response(tcpAddr)
	if _, err := writeAllWithThrottleAndCount(rv.Ctx, rv.Conn, socks5Response, &rv.FullRequest.Bytes, rv.KeyInfo.Key); err != nil {
		return err
	}
	return tlsPreflightAndCopy(rv, rv.Conn, conn.Conn)
}

func handleSocks5OverSocks5(rv *request.Request, proxyConn request.ProxyConn) error {
	tcpAddr := proxyConn.Conn.LocalAddr().(*net.TCPAddr)
	utils.SetIPZone(tcpAddr)

	socks5Response := utils.CreateSocks5Response(tcpAddr)
	if _, err := writeAllWithThrottleAndCount(rv.Ctx, rv.Conn, socks5Response, &rv.FullRequest.Bytes, rv.KeyInfo.Key); err != nil {
		return err
	}
	return tlsPreflightAndCopy(rv, rv.Conn, proxyConn.Conn)
}

// Optimize bidirectional data copy using buffered channels and a fixed buffer pool
func bidirectionalDataCopy(rv *request.Request, c1, c2 net.Conn, bytesCopied *int64) {
	go copyDataWithBuffer(rv, c2, c1, bytesCopied, rv.KeyInfo.Key)
	copyDataWithBuffer(rv, c1, c2, bytesCopied, rv.KeyInfo.Key)
}

// copyDataWithBuffer copies from src to dst with throttling, deadlines, and buffer reuse
func copyDataWithBuffer(rv *request.Request, src net.Conn, dst net.Conn, bytesCopied *int64, key string) {
	defer func() {
		_ = src.Close()
		_ = dst.Close()
	}()

	bufCh := make(chan pooledSlice, 4) // Optimized for low-memory (saves 32KB per connection)

	var once sync.Once
	done := make(chan struct{})
	stop := func() { once.Do(func() { close(done) }) }

	go func() {
		defer close(bufCh)

		var nextReadDL time.Time

		for {
			select {
			case <-rv.Ctx.Done():
				return
			case <-done:
				return
			default:
			}

			p := bufferPool.Get().(*[]byte)
			buf := *p

			now := time.Now()
			if now.After(nextReadDL) {
				nextReadDL = now.Add(readTimeout)
				if err := src.SetReadDeadline(nextReadDL); err != nil {
					bufferPool.Put(p)
					return
				}
			}

			n, err := src.Read(buf)

			if n > 0 {
				select {
				case bufCh <- pooledSlice{p: p, n: n}:
				case <-done:
					bufferPool.Put(p)
					return
				}
			} else {
				bufferPool.Put(p)
			}

			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
	}()

	// كاش للـdeadline لتقليل syscalls
	var nextWriteDL time.Time

	for ps := range bufCh {
		// fast exit on context cancellation
		select {
		case <-rv.Ctx.Done():
			bufferPool.Put(ps.p)
			// stop + drain to avoid buffer leaks
			stop()
			_ = src.SetReadDeadline(time.Now())
			for rem := range bufCh {
				bufferPool.Put(rem.p)
			}
			return
		default:
		}

		// set the write deadline only when needed
		now := time.Now()
		if now.After(nextWriteDL) {
			nextWriteDL = now.Add(writeTimeout)
			if err := dst.SetWriteDeadline(nextWriteDL); err != nil {
				bufferPool.Put(ps.p)
				// stop + drain to avoid buffer leaks
				stop()
				_ = src.SetReadDeadline(time.Now()) // cancel the reader deadline immediately
				for rem := range bufCh {
					bufferPool.Put(rem.p)
				}
				return
			}
		}

		data := (*ps.p)[:ps.n]
		if _, err := writeAllWithThrottleAndCount(rv.Ctx, dst, data, bytesCopied, key); err != nil {
			bufferPool.Put(ps.p)
			// stop + drain to avoid buffer leaks
			stop()
			_ = src.SetReadDeadline(time.Now()) // cancel the reader deadline immediately
			for rem := range bufCh {
				bufferPool.Put(rem.p)
			}
			return
		}

		// أعد البافر بكامل سعته إلى الـpool
		bufferPool.Put(ps.p)
	}
}

// zeroCopyWriter implements zero-copy writes
type zeroCopyWriter struct {
	Conn       net.Conn
	TotalBytes *int64
	Key        string
	Ctx        context.Context
}

func (w *zeroCopyWriter) Write(p []byte) (int, error) {
	return writeAllWithThrottleAndCount(w.Ctx, w.Conn, p, w.TotalBytes, w.Key)
}

// Optimize writeAllWithThrottleAndCount with zero-copy operations
func writeAllWithThrottleAndCount(ctx context.Context, conn net.Conn, p []byte, bytesCopied *int64, key string) (int, error) {
	if ctx == nil {
		panic("throttler: nil context passed to writeAllWithThrottleAndCount")
	}
	if waitErr := throttler.GlobalThrottler.Wait(ctx, key, len(p)); waitErr != nil {
		return 0, waitErr
	}

	// Ensure full write (handle partial writes)
	totalWritten := 0
	for totalWritten < len(p) {
		n, err := conn.Write(p[totalWritten:])
		if n > 0 {
			atomic.AddInt64(bytesCopied, int64(n))
			totalWritten += n
		}
		if err != nil {
			return totalWritten, err
		}
	}
	return totalWritten, nil
}

func sendConnectRequest(proxyConn request.ProxyConn, rv *request.Request) error {
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", rv.Host, rv.Host)
	if rv.UpstreamProxy.Username != "" && rv.UpstreamProxy.Password != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(rv.UpstreamProxy.Username + ":" + rv.UpstreamProxy.Password))
		req += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}
	req += "\r\n"
	_, err := writeAllWithThrottleAndCount(rv.Ctx, proxyConn.Conn, []byte(req), &rv.FullRequest.Bytes, rv.KeyInfo.Key)
	return err
}

func setProxyAuthHeaders(rv *request.Request) {
	if rv.UpstreamProxy.Username != "" && rv.UpstreamProxy.Password != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(rv.UpstreamProxy.Username + ":" + rv.UpstreamProxy.Password))
		rv.RawRequest.Header.Set("Proxy-Authorization", "Basic "+auth)
	}
}

func waitForProxyResponse(ctx context.Context, conn net.Conn, req *http.Request) (*http.Response, error) {
	deadline := time.Now().Add(globalTimeout)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	defer conn.SetReadDeadline(time.Time{}) // cancel the deadline after completion

	type result struct {
		resp *http.Response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		r, e := http.ReadResponse(bufio.NewReader(conn), req)
		ch <- result{r, e}
	}()

	select {
	case <-ctx.Done():
		// إفاقة أي قراءة عالقة فورًا
		_ = conn.SetReadDeadline(time.Now())
		res := <-ch
		if res.err == nil {
			if res.resp != nil {
				_ = res.resp.Body.Close()
			}
		}
		return nil, ctx.Err()
	case res := <-ch:
		return res.resp, res.err
	}
}

// Optimize writeResponseToClient with zero-copy operations
func writeResponseToClient(rv *request.Request, response *http.Response) error {
	// Get buffer from pool to avoid per-request allocation
	bufPtr := headerBufferPool.Get().(*[]byte)
	defer func() {
		*bufPtr = (*bufPtr)[:0] // Reset buffer length
		// Only return to pool if capacity is reasonable (prevent memory bloat from huge headers)
		if cap(*bufPtr) <= 8192 {
			headerBufferPool.Put(bufPtr)
		}
		// Oversized buffers (>8KB) are garbage collected instead of pooled
	}()

	headerBuf := *bufPtr
	headerBuf = append(headerBuf, fmt.Sprintf("HTTP/%d.%d %d %s\r\n",
		response.ProtoMajor, response.ProtoMinor,
		response.StatusCode, http.StatusText(response.StatusCode))...)

	// Write headers directly to buffer
	for k, v := range response.Header {
		for _, vv := range v {
			headerBuf = append(headerBuf, k+": "+vv+"\r\n"...)
		}
	}
	headerBuf = append(headerBuf, "\r\n"...)

	// Write headers in one go with zero-copy
	if _, err := writeAllWithThrottleAndCount(rv.Ctx, rv.Conn, headerBuf, &rv.FullRequest.Bytes, rv.KeyInfo.Key); err != nil {
		return err
	}

	// Use io.Copy for body with our optimized writer
	_, copyErr := io.Copy(&zeroCopyWriter{
		Conn:       rv.Conn,
		TotalBytes: &rv.FullRequest.Bytes,
		Key:        rv.KeyInfo.Key,
		Ctx:        rv.Ctx,
	}, response.Body)
	return copyErr
}

// tlsPreflightAndCopy peeks the client's TLS ClientHello to extract SNI, enforces
// blacklist if present, forwards buffered bytes, then starts bidirectional copy.
func tlsPreflightAndCopy(rv *request.Request, client net.Conn, server net.Conn) error {
	// Skip preflight when the target is already a hostname (domain checks were applied earlier)
	host := rv.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip == nil {
		logging.Info("sni_preflight_skipped_hostname", zap.String("host", host))
		bidirectionalDataCopy(rv, client, server, &rv.FullRequest.Bytes)
		return nil
	}

	// Skip preflight when no domain blacklist is configured for this key
	if rv.KeyInfo == nil || (len(rv.KeyInfo.BlacklistedDomainPatterns) == 0 && len(rv.KeyInfo.BlacklistedDomains) == 0) {
		logging.Info("sni_preflight_skipped_no_blacklist", zap.String("host", host))
		bidirectionalDataCopy(rv, client, server, &rv.FullRequest.Bytes)
		return nil
	}

	const maxPeek = 4096
	const peekTimeout = 300 * time.Millisecond

	sni, buf, _, err := utils.PeekClientHelloSNI(client, peekTimeout, maxPeek)
	if err != nil {
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			logging.Warn("sni_preflight_io_error", zap.String("host", host), zap.Error(err))
			return err
		}
	}
	if sni == "" {
		logging.Info("sni_preflight_applied_no_sni", zap.String("host", host))
	} else {
		logging.Info("sni_preflight_applied_with_sni", zap.String("host", host), zap.String("sni", sni))
	}
	if sni != "" {
		if keystore.KeyStoreInstance.CheckBlacklistedDomain(rv.KeyInfo.Key, sni) {
			logging.Info("sni_preflight_blocked", zap.String("host", host), zap.String("sni", sni))
			_ = server.Close()
			_ = client.Close()
			return fmt.Errorf("SNI %s is blacklisted", sni)
		}
	}
	if len(buf) > 0 {
		zw := &zeroCopyWriter{Conn: server, TotalBytes: &rv.FullRequest.Bytes, Key: rv.KeyInfo.Key, Ctx: rv.Ctx}
		if _, werr := zw.Write(buf); werr != nil {
			logging.Warn("sni_preflight_forward_error", zap.String("host", host), zap.Error(werr))
			return werr
		}
	}
	bidirectionalDataCopy(rv, client, server, &rv.FullRequest.Bytes)
	return nil
}
