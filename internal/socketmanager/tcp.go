package socketmanager

import (
	"bufio"
	"context"
	"log"
	"net"
	"riptide/internal/acl"
	"riptide/internal/common"
	"riptide/internal/handlers/http"
	"riptide/internal/handlers/socks5"
	"riptide/internal/logging"
	"riptide/internal/request"
	clickhousepkg "riptide/pkg/clickhouse"
	"riptide/pkg/errors"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"
)

func StartTcpServer(params common.SocketParams) {
	var listener net.Listener
	var err error

	// Prepare a ListenConfig that sets SO_REUSEADDR (and other opts in setSocketOptions)
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if controlErr := c.Control(func(fd uintptr) {
				sockErr = setSocketOptions(fd)
			}); controlErr != nil {
				return controlErr
			}
			return sockErr
		},
	}

	// Retry loop to bind to the address
	for {
		listener, err = lc.Listen(context.Background(), "tcp", params.Addr)
		if err != nil {
			// Check if the error is due to the address being already in use
			if isAddrInUseError(err) {
				logging.Warn("Address already in use, retrying to bind after 1s...", zap.Error(err))
				time.Sleep(1 * time.Second)
				continue
			}
			// For other errors, log and terminate the program
			log.Fatalf("Failed to start listener: %v", err)
		}
		break // Successfully bound to the address
	}
	defer listener.Close()

	logging.Info("Starting TCP server", zap.Any("params", params))
	acceptConnections(listener, params)
}

// Helper function to determine if the error is due to the address being already in use
func isAddrInUseError(err error) bool {
	// This check can be enhanced based on the operating system and specific error types
	return strings.Contains(err.Error(), "address already in use")
}

func acceptConnections(listener net.Listener, params common.SocketParams) {
	for {
		c, err := listener.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "too many open files") {
				log.Fatalf("Fatal error: %v. Exiting program.", err)
			} else {
				log.Printf("Failed to accept connection: %v", err)
			}
			continue
		}
		go handleConnection(c, params)
	}
}

func handleConnection(c net.Conn, params common.SocketParams) {
	defer c.Close() // Always close connection properly

	var rv request.Request
	var err error

	// Blocking is handled by iptables/ipset at the kernel level.
	// We intentionally do not perform an in-process ACL pre-check here
	// so that unblocking via ipset takes effect immediately.

	reader := bufio.NewReader(c)

	defer func() {
		if rv.Cancel != nil {
			rv.Cancel()
		}
	}()
	buf, err := reader.Peek(1)
	if err != nil {
		logging.Error("Failed to read from connection", zap.Error(err))
		return
	}

	if isSocks5Request(buf) {
		rv, err = socks5.HandleSocks5(reader, c, params)
	} else {
		rv, err = http.HandleHttp(reader, c, params)
	}
	if err != nil {
		rv.FullRequest.Success = false
		rv.FullRequest.Error = err.Error()

		// Count unauthenticated attempts for missing/invalid credentials and socks5 auth failures
		if err == errors.NoAuthHeader || err == errors.KeyNotFoundInKeystore ||
			err == errors.FailedToAuthenticateByIPSocks5 || err == errors.FailedToAuthenticateByUserPassSocks5 {
			acl.RegisterUnauthAttemptFromAddr(c.RemoteAddr().String())
		}

		logging.Error("Failed to handle request",
			zap.Error(err),
			zap.String("host", rv.Host),
			zap.String("type", rv.Type),
			zap.String("user", rv.Credentials.User),
			zap.String("package", rv.Credentials.Package),
			zap.String("country", rv.Credentials.Country),
			zap.String("session", rv.Credentials.Session),
			zap.String("realm", rv.Credentials.Realm),
			zap.String("asn", rv.Credentials.ASN),
			zap.String("speed", rv.Credentials.Speed),
			zap.String("time", rv.Credentials.Time),
			zap.String("city", rv.Credentials.City),
			zap.String("state", rv.Credentials.State),
			zap.String("upstream_proxy_name", rv.UpstreamProxy.Name),
			zap.String("upstream_proxy_ip", rv.UpstreamProxy.IP),
			zap.String("upstream_proxy_username", rv.UpstreamProxy.Username),
			zap.String("upstream_proxy_password", rv.UpstreamProxy.Password),
			zap.Bool("upstream_proxy_socks5", rv.UpstreamProxy.Socks5),
			zap.Int("upstream_proxy_port", rv.UpstreamProxy.Port),
			zap.Bool("upstream_proxy_require_auth", rv.UpstreamProxy.RequireAuth),
			zap.String("remote_addr", c.RemoteAddr().String()),
			zap.Int64("timestamp", rv.Timestamp),
			zap.Bool("keep_alive", rv.KeepAlive),
		)
	} else {
		rv.FullRequest.Success = true
		// Grant success credits for abuse tracker
		acl.RegisterAuthSuccessFromAddr(c.RemoteAddr().String())
		logging.Info("Request handled successfully",
			zap.String("host", rv.Host),
			zap.String("type", rv.Type),
			zap.String("user", rv.Credentials.User),
			zap.String("package", rv.Credentials.Package),
			zap.String("country", rv.Credentials.Country),
			zap.String("session", rv.Credentials.Session),
			zap.String("realm", rv.Credentials.Realm),
			zap.String("asn", rv.Credentials.ASN),
			zap.String("speed", rv.Credentials.Speed),
			zap.String("time", rv.Credentials.Time),
			zap.String("city", rv.Credentials.City),
			zap.String("state", rv.Credentials.State),
			zap.String("upstream_proxy_name", rv.UpstreamProxy.Name),
			zap.String("upstream_proxy_ip", rv.UpstreamProxy.IP),
			zap.String("upstream_proxy_username", rv.UpstreamProxy.Username),
			zap.String("upstream_proxy_password", rv.UpstreamProxy.Password),
			zap.Bool("upstream_proxy_socks5", rv.UpstreamProxy.Socks5),
			zap.Int("upstream_proxy_port", rv.UpstreamProxy.Port),
			zap.Bool("upstream_proxy_require_auth", rv.UpstreamProxy.RequireAuth),
			zap.String("remote_addr", c.RemoteAddr().String()),
			zap.Int64("timestamp", rv.Timestamp),
			zap.Bool("keep_alive", rv.KeepAlive),
		)
	}

	err = clickhousepkg.AddRequest(rv.FullRequest)
	if err != nil {
		logging.Error("[CLICKHOUSE] Failed to add request to ClickHouse: " + err.Error())
	}
}

func isSocks5Request(buf []byte) bool {
	return len(buf) >= 1 && buf[0] == 0x05
}
