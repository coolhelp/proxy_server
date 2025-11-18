package auth

import (
	"net"
	"riptide/internal/acl/keystore"
	"riptide/internal/handlers/utils"
	"riptide/internal/request"
	"riptide/pkg/errors"
	"riptide/pkg/statuscode"
	"strings"
)

func AuthenticateByIP(rv *request.Request) error {
	addr := rv.Conn.RemoteAddr().String()
	clientIP, _, _ := net.SplitHostPort(addr)
	keyInfo, found := keystore.KeyStoreInstance.GetKeyByIP(clientIP)
	if !found {
		utils.WriteStatus(rv.Conn, statuscode.StatusConnectionNotAllowed)
		return errors.KeyNotFoundInKeystore
	}
	rv.KeyInfo = keyInfo
	setUserDetailsFromKey(rv, keyInfo.Key)
	// mark IP-auth details for runtime revalidation
	rv.AuthByIP = true
	rv.AuthClientIP = clientIP
	return nil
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
