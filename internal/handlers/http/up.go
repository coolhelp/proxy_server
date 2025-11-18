package http

import (
	"net/http"
	"riptide/internal/acl"
	"riptide/internal/acl/keystore"
	"riptide/internal/common"
	"riptide/internal/request"
	"riptide/pkg/errors"
)

func authenticateByProxyAuth(rv *request.Request, parsedRequest *http.Request, params common.SocketParams) error {
	authHeader := parsedRequest.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		return errors.NoAuthHeader
	}

	rv.Credentials.ParseAuthentication(authHeader, true)
	if rv.Credentials.Package == "" {
		rv.Credentials.Package = params.DefaultPackage
	}

	key := acl.ComputeKey(rv.Credentials.User, rv.Credentials.Password, rv.Credentials.Package, params.ProviderName)
	exists, keyInfo := keystore.KeyStoreInstance.KeyExists(key)
	if !exists {
		return errors.KeyNotFoundInKeystore
	}
	rv.KeyInfo = keyInfo
	return processKey(rv)
}
