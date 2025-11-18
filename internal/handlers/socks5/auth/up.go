package auth

import (
	"fmt"
	"io"
	"riptide/internal/acl"
	"riptide/internal/acl/keystore"
	"riptide/internal/common"
	"riptide/internal/request"
	"riptide/pkg/errors"
)

func AuthenticateByUserPass(rv *request.Request, params common.SocketParams) error {
	buf := make([]byte, 513)                // Maximum buffer size
	n, err := io.ReadFull(rv.Conn, buf[:2]) // Read version and username length
	if err != nil {
		return err
	}
	if buf[0] != 0x01 {
		return errors.Socks5VersionNotSupported
	}
	ulen := int(buf[1])
	totalRead := 2

	// Read username
	n, err = io.ReadFull(rv.Conn, buf[totalRead:totalRead+ulen])
	if err != nil {
		return err
	}
	totalRead += n
	username := string(buf[2 : 2+ulen])

	// Read password length
	n, err = io.ReadFull(rv.Conn, buf[totalRead:totalRead+1])
	if err != nil {
		return err
	}
	totalRead += n
	plen := int(buf[totalRead-1])

	// Read password
	n, err = io.ReadFull(rv.Conn, buf[totalRead:totalRead+plen])
	if err != nil {
		return err
	}
	password := string(buf[totalRead : totalRead+plen])

	rv.Credentials.User = username
	rv.Credentials.Password = password

	// Authenticate the user (your existing authentication logic)
	rv.Credentials.ParseAuthentication(fmt.Sprintf("%s:%s", rv.Credentials.User, rv.Credentials.Password), false)
	if rv.Credentials.Package == "" {
		rv.Credentials.Package = params.DefaultPackage
	}

	key := acl.ComputeKey(rv.Credentials.User, rv.Credentials.Password, rv.Credentials.Package, params.ProviderName)
	exists, keyInfo := keystore.KeyStoreInstance.KeyExists(key)
	if !exists {
		return errors.KeyNotFoundInKeystore
	}
	rv.KeyInfo = keyInfo
	// Send authentication success
	response := []byte{0x01, 0x00}
	rv.Conn.Write(response)
	return nil
}
