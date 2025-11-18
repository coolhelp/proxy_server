package http

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"riptide/internal/acl/keystore"
	"riptide/internal/acl/threadcap"
	"riptide/internal/common"
	"riptide/internal/handlers/utils"
	"riptide/internal/logging"
	"riptide/internal/proxytunnel/local"
	"riptide/internal/proxytunnel/upstream"
	"riptide/internal/request"
	"riptide/pkg/errors"
	"riptide/pkg/statuscode"

	"go.uber.org/zap"
)

func HandleHttp(reader *bufio.Reader, conn net.Conn, params common.SocketParams) (request.Request, error) {
	rv := request.NewRequest(conn, "http")
	defer func(rv *request.Request) {
		if rv.ConcurrencyCounter != nil {
			defer rv.ConcurrencyCounter.Decrement()
		}
		err := rv.Close()
		if err != nil {
			logging.Error("Failed to close request", zap.Error(err))
		}
	}(&rv)

	rv.FullRequest.UserIP = rv.Conn.RemoteAddr().String()

	parsedRequest, err := http.ReadRequest(reader)
	if err != nil {
		logging.Error("Failed to read HTTP request", zap.Error(err))
		utils.WriteStatus(rv.Conn, statuscode.Status400BadRequest)
		return rv, errors.BadRequest
	}

	rv.RawRequest = parsedRequest
	rv.Host = rv.RawRequest.Host

	// Authentication: try Proxy-Authorization header first; fallback to IP allowlist when missing/invalid
	if err = authenticateByProxyAuth(&rv, parsedRequest, params); err != nil {
		if err2 := authenticateByIP(&rv, parsedRequest); err2 != nil {
			// If both failed, respond 407 for HTTP and keep connection open
			rv.KeepAlive = true
			utils.WriteStatus(rv.Conn, statuscode.Status407ProxyAuth)
			return rv, err
		}
	}

	// Always close upstream to ensure proper cleanup
	rv.RawRequest.Header.Set("Connection", "close")
	rv.FullRequest.User = rv.Credentials.User
	rv.FullRequest.Package = rv.Credentials.Package
	rv.FullRequest.Country = rv.Credentials.Country
	rv.FullRequest.Session = rv.Credentials.Session
	rv.FullRequest.Realm = rv.Credentials.Realm
	rv.FullRequest.ASN = rv.Credentials.ASN
	rv.FullRequest.Speed = rv.Credentials.Speed
	rv.FullRequest.Zip = rv.Credentials.Zip
	rv.FullRequest.ISP = rv.Credentials.ISP
	rv.FullRequest.Time = rv.Credentials.Time
	rv.FullRequest.Password = rv.Credentials.Password
	rv.FullRequest.City = rv.Credentials.City
	rv.FullRequest.State = rv.Credentials.State

	_, port, err := net.SplitHostPort(rv.Host)
	if err != nil {
		port = "80"
	}
	blacklisted := keystore.KeyStoreInstance.CheckWhitelistedPort(rv.KeyInfo.Key, port)
	if blacklisted {
		utils.WriteStatus(rv.Conn, statuscode.Status403Forbidden)
		return rv, fmt.Errorf("port %s is blacklisted", port)
	}

	if rv.Credentials.Package != "isp" && rv.Credentials.Package != "ipv6" {
		err = upstream.HandleRequestUpstream(&rv)
	} else {
		err = local.HandleRequestLocal(rv)
	}

	return rv, err
}

func processKey(rv *request.Request) error {
	if keystore.KeyStoreInstance.CheckBlacklistedDomain(rv.KeyInfo.Key, rv.RawRequest.Host) {
		utils.WriteStatus(rv.Conn, statuscode.Status403Forbidden)
		return errors.BlacklistedDomain
	}

	packageType, err := request.ExtractPackageType(rv.KeyInfo.Key)
	if err != nil {
		utils.WriteStatus(rv.Conn, statuscode.Status500InternalServerError)
		return errors.InternalServerError
	}
	rv.Credentials.Package = packageType

	if rv.KeyInfo.NeedsThreadLimit {
		concurrencyCounter := threadcap.GlobalPool.GetCounter(rv.KeyInfo.Key)
		if concurrencyCounter == nil {
			utils.WriteStatus(rv.Conn, statuscode.Status500InternalServerError)
			return errors.FailedToGetConcurrencyCounter
		}
		// print with what remote conn we are incrementing
		if !concurrencyCounter.Increment() {
			utils.WriteStatus(rv.Conn, statuscode.Status429TooManyRequests)
			return errors.TooManyRequests
		}
		rv.ConcurrencyCounter = concurrencyCounter
	}

	return nil
}
