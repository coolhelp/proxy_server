package socks5

import (
	"bufio"
	"fmt"
	"net"
	"riptide/internal/acl/keystore"
	"riptide/internal/acl/threadcap"
	"riptide/internal/common"
	"riptide/internal/handlers/socks5/auth"
	"riptide/internal/handlers/socks5/proxy"
	"riptide/internal/handlers/utils"
	"riptide/internal/logging"
	"riptide/internal/proxytunnel/local"
	"riptide/internal/proxytunnel/upstream"
	"riptide/internal/request"
	"riptide/pkg/errors"
	"riptide/pkg/statuscode"

	"go.uber.org/zap"
)

func HandleSocks5(reader *bufio.Reader, conn net.Conn, params common.SocketParams) (request.Request, error) {
	rv := request.NewRequest(conn, "socks5")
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

	// Pass bufio.Reader instead of conn to the HandShake to avoid re-reading the connection prematurely
	method, err := proxy.HandShake(&rv, reader, params)
	if err != nil {
		return rv, errors.FailedSocks5Handshake
	}

	switch method {
	case 0x02: // username/password selected
		if err := auth.AuthenticateByUserPass(&rv, params); err != nil {
			// Fallback to IP auth on invalid/missing user/pass
			if err := auth.AuthenticateByIP(&rv); err != nil {
				// auth failed entirely; send user/pass failure and stop
				_, _ = rv.Conn.Write([]byte{0x01, 0x01})
				return rv, errors.FailedToAuthenticateByUserPassSocks5
			}
			// IP auth succeeded; complete sub-negotiation successfully
			_, _ = rv.Conn.Write([]byte{0x01, 0x00})
		}
	case 0x00: // no-auth selected -> validate by IP allowlist
		if err := auth.AuthenticateByIP(&rv); err != nil {
			utils.WriteStatus(rv.Conn, statuscode.StatusConnectionNotAllowed)
			return rv, errors.FailedToAuthenticateByIPSocks5
		}
	default:
		return rv, errors.FailedSocks5Handshake
	}

	// Pass the bufio.Reader to ParseTarget instead of using raw connection
	addr, err := proxy.ParseTarget(reader, rv.Conn)
	if err != nil {
		return rv, errors.FailedToParseTarget
	}
	rv.Host = addr

	if err = processKey(&rv); err != nil {
		return rv, err
	}
	rv.FullRequest.Host = addr
	rv.FullRequest.User = rv.Credentials.User
	rv.FullRequest.Package = rv.Credentials.Package
	rv.FullRequest.Country = rv.Credentials.Country
	rv.FullRequest.Session = rv.Credentials.Session
	rv.FullRequest.Realm = rv.Credentials.Realm
	rv.FullRequest.ASN = rv.Credentials.ASN
	rv.FullRequest.Speed = rv.Credentials.Speed
	rv.FullRequest.Time = rv.Credentials.Time
	rv.FullRequest.Password = rv.Credentials.Password
	rv.FullRequest.City = rv.Credentials.City
	rv.FullRequest.State = rv.Credentials.State
	rv.FullRequest.UserIP = rv.Conn.RemoteAddr().String()

	_, port, err := net.SplitHostPort(rv.Host)
	if err != nil {
		port = "80"
	}
	blacklisted := keystore.KeyStoreInstance.CheckWhitelistedPort(rv.KeyInfo.Key, port)
	if blacklisted {
		utils.WriteStatus(rv.Conn, statuscode.StatusConnectionNotAllowed)
		return rv, fmt.Errorf("port %s is blacklisted", port)
	}

	if rv.Credentials.Package != "isp" && rv.Credentials.Package != "ipv6" {
		err = upstream.HandleRequestUpstream(&rv)
		if err != nil {
			return rv, err
		}
	} else {
		err = local.HandleRequestLocal(rv)
		if err != nil {
			return rv, err
		}
	}
	return rv, nil
}

func processKey(rv *request.Request) (retErr error) {
	var status []byte

	// Setup defer for error handling
	defer func() {
		if retErr != nil {
			utils.WriteStatus(rv.Conn, status)
			rv.Conn.Write([]byte{0x01, 0x00})
		}
	}()

	if keystore.KeyStoreInstance.CheckBlacklistedDomain(rv.KeyInfo.Key, rv.Host) {
		status = statuscode.StatusConnectionRefused
		return errors.BlacklistedDomain
	}

	packageType, err := request.ExtractPackageType(rv.KeyInfo.Key)
	if err != nil {
		status = statuscode.StatusGeneralFailure
		return errors.InternalServerError
	}
	rv.Credentials.Package = packageType

	if rv.KeyInfo.NeedsThreadLimit {
		concurrencyCounter := threadcap.GlobalPool.GetCounter(rv.KeyInfo.Key)
		if concurrencyCounter == nil {
			status = statuscode.StatusGeneralFailure
			return errors.InternalServerError
		}
		if !concurrencyCounter.Increment() {
			status = statuscode.StatusConnectionNotAllowed
			return errors.TooManyRequests
		}
		rv.ConcurrencyCounter = concurrencyCounter
	}

	return nil
}
