package http

import (
	"net"
	"net/http"
	"riptide/internal/acl/keystore"
	"riptide/internal/request"
	"riptide/pkg/errors"
	"strings"
)

func authenticateByIP(rv *request.Request, parsedRequest *http.Request) error {
	clientIP := getClientIP(rv.Conn, parsedRequest)

	keyInfo, found := keystore.KeyStoreInstance.GetKeyByIP(clientIP)
	if !found {
		return errors.KeyNotFoundInKeystore
	}
	rv.KeyInfo = keyInfo
	setUserDetailsFromKey(rv, keyInfo.Key)
	// mark IP-auth details for runtime revalidation
	rv.AuthByIP = true
	rv.AuthClientIP = clientIP
	return processKey(rv)
}

func getClientIP(conn net.Conn, parsedRequest *http.Request) string {
	xForwardedFor := parsedRequest.Header.Get("X-Forwarded-For")
	if xForwardedFor != "" {
		return strings.TrimSpace(strings.Split(xForwardedFor, ",")[0])
	}

	addr := conn.RemoteAddr().String()
	clientIP, _, _ := net.SplitHostPort(addr)
	return clientIP
}
func setUserDetailsFromKey(rv *request.Request, key string) {
	parts := strings.Split(key, ":")
	if len(parts) < 3 {
		return
	}
	rv.Credentials.User = parts[1]
	rv.Credentials.Password = parts[2]
	rv.Credentials.Package = parts[0]
}
