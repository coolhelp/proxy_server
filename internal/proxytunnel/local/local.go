package local

import (
	"context"
	"log"
	"net"
	"riptide/internal/acl/keystore"
	"riptide/internal/ipallocator"
	"riptide/internal/proxytunnel/utils"
	"riptide/internal/request"
	"riptide/internal/statistics"
	"riptide/pkg/dnscache"
	"riptide/pkg/errors"
	"riptide/pkg/throttler"
	"sync"
	"time"
)

var (
	dnsCache        *dnscache.DNSCache
	cleanupInterval = 20 * time.Minute
	cacheExpiration = 30 * time.Minute
	bufferPool      *sync.Pool
	Stats           *statistics.Statistics
)

const (
	maxRetries      = 3
	perRetryTimeout = 1 * time.Second
	ReadTimeout     = 10 * time.Second

	bufferSize = 128 * 1024

	chunkSize = 8 * 1024
)

func init() {
	dnsCache = dnscache.NewDNSCache(cacheExpiration, cleanupInterval)
	log.Println("DNS Cache initialized")
	Stats = statistics.GetStatistics()

	bufferPool = &sync.Pool{
		New: func() interface{} {
			return make([]byte, bufferSize)
		},
	}
}

func HandleRequestLocal(rv request.Request) error {
	return retryConnection(rv)
}

func retryConnection(rv request.Request) error {
	return establishConnection(rv)
}

func establishConnection(rv request.Request) error {
	host, ip, err := lookupIp(rv)
	if err != nil {
		return err
	}
	if ip == nil {
		log.Println("Failed to lookup IP for host:", host)
		return errors.InternalServerError
	}

	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
	ctx, cancel := context.WithTimeout(rv.Ctx, perRetryTimeout)
	defer cancel()

	dialHost := rv.Host
	if rv.Type == "http" {
		dialHost = host
	}

	dialConn, err := dialer.DialContext(ctx, "tcp", dialHost)
	if err != nil {
		return err
	}
	defer dialConn.Close()

	proxyConn := request.NewProxyConn(dialConn)
	defer proxyConn.Close()

	switch {
	case rv.Type == "http" && rv.RawRequest.Method == "CONNECT":
		return handleHTTPS(rv, proxyConn)
	case rv.Type == "http":
		return handleHttp(rv, proxyConn)
	default:
		return handleSocks5(rv, proxyConn)
	}
}

func handleHttp(rv request.Request, proxyConn request.ProxyConn) error {

	if err := rv.RawRequest.Write(proxyConn.Conn); err != nil {
		return err
	}

	copyDataWithBuffer(rv.Conn, proxyConn.Conn, rv.KeyInfo.Key, rv.Ctx)
	return nil
}

func handleHTTPS(rv request.Request, proxyConn request.ProxyConn) error {

	if _, err := rv.Conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
		return err
	}

	// Only preflight when the target is an IP; hostnames were already filtered
	host := rv.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		// Skip when no blacklist configured
		if rv.KeyInfo != nil && (len(rv.KeyInfo.BlacklistedDomainPatterns) > 0 || len(rv.KeyInfo.BlacklistedDomains) > 0) {
			// SNI preflight: peek ClientHello from client and enforce domain blacklist
			const maxPeek = 4096
			const peekTimeout = 300 * time.Millisecond
			sni, buf, _, err := utils.PeekClientHelloSNI(rv.Conn, peekTimeout, maxPeek)
			if err != nil {
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					return err
				}
			}
			if sni != "" {
				if keystore.KeyStoreInstance.CheckBlacklistedDomain(rv.KeyInfo.Key, sni) {
					return errors.BlacklistedDomain
				}
			}
			if len(buf) > 0 {
				if _, werr := proxyConn.Conn.Write(buf); werr != nil {
					return werr
				}
			}
		}
	}

	go copyDataWithBuffer(proxyConn.Conn, rv.Conn, rv.KeyInfo.Key, rv.Ctx)
	copyDataWithBuffer(rv.Conn, proxyConn.Conn, rv.KeyInfo.Key, rv.Ctx)
	return nil
}

func handleSocks5(rv request.Request, proxyConn request.ProxyConn) error {
	tcpAddr := proxyConn.Conn.LocalAddr().(*net.TCPAddr)
	utils.SetIPZone(tcpAddr)

	rep := utils.CreateSocks5Response(tcpAddr)
	if _, err := rv.Conn.Write(rep); err != nil {
		return err
	}

	// Only preflight when the target is an IP; hostnames were already filtered
	host := rv.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		// Skip when no blacklist configured
		if rv.KeyInfo != nil && (len(rv.KeyInfo.BlacklistedDomainPatterns) > 0 || len(rv.KeyInfo.BlacklistedDomains) > 0) {
			// SNI preflight for SOCKS5 after success response (client speaks TLS next)
			const maxPeek = 4096
			const peekTimeout = 300 * time.Millisecond
			sni, buf, _, err := utils.PeekClientHelloSNI(rv.Conn, peekTimeout, maxPeek)
			if err != nil {
				if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					return err
				}
			}
			if sni != "" {
				if keystore.KeyStoreInstance.CheckBlacklistedDomain(rv.KeyInfo.Key, sni) {
					return errors.BlacklistedDomain
				}
			}
			if len(buf) > 0 {
				if _, werr := proxyConn.Conn.Write(buf); werr != nil {
					return werr
				}
			}
		}
	}

	go copyDataWithBuffer(proxyConn.Conn, rv.Conn, rv.KeyInfo.Key, rv.Ctx)
	copyDataWithBuffer(rv.Conn, proxyConn.Conn, rv.KeyInfo.Key, rv.Ctx)
	return nil
}

func copyDataWithBuffer(dst net.Conn, src net.Conn, key string, ctx context.Context) {

	buf := make([]byte, 128*1024)

	const chunkSize = 1 * 1024

	for {

		if err := src.SetReadDeadline(time.Now().Add(ReadTimeout)); err != nil {
			return
		}

		n, err := src.Read(buf)
		if n > 0 {
			left := n
			offset := 0

			for left > 0 {
				c := chunkSize
				if c > left {
					c = left
				}

				if waitErr := throttler.GlobalThrottler.Wait(ctx, key, c); waitErr != nil {
					return
				}

				if err := dst.SetWriteDeadline(time.Now().Add(ReadTimeout)); err != nil {
					return
				}

				if _, writeErr := dst.Write(buf[offset : offset+c]); writeErr != nil {
					return
				}

				if statsErr := Stats.AddData(key, int64(c)); statsErr != nil {
					return
				}

				offset += c
				left -= c
			}
		}

		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {

				continue
			}

			return
		}
	}
}

func lookupIp(rv request.Request) (string, net.IP, error) {
	var host string
	var err error
	var ip net.IP

	switch rv.Credentials.Package {
	case "ipv6":
		host, err = dnsCache.Lookup(rv.Ctx, rv.Host, true, false)
		if err != nil {
			return "", nil, err
		}
		if rv.Credentials.Session != "" {
			ip, err = ipallocator.GetIPv6ForSession(rv.Credentials.Session, 10)
			if err != nil {
				ip = ipallocator.RandomIPv6()
			}
		} else {
			ip = ipallocator.RandomIPv6()
		}

	case "isp", "ip":
		host, err = dnsCache.Lookup(rv.Ctx, rv.Host, false, false)
		if err != nil {
			return "", nil, err
		}
		if rv.Credentials.Session != "" {
			ip, err = ipallocator.RetrieveIP(rv.Credentials.Session, 10)
			if err != nil {
				ip = ipallocator.RandomIP()
			}
		} else if rv.Credentials.Identifier != "" {
			ip, err = ipallocator.GetIPByLong(rv.Credentials.Identifier)
			if err != nil {
				ip = ipallocator.RandomIP()
			}
		} else {
			ip = ipallocator.RandomIP()
		}

	default:

		return "", nil, errors.InternalServerError
	}

	return host, ip, nil
}
