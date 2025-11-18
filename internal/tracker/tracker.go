package tracker

import (
	"fmt"
	"net"
	"riptide/internal/acl/keystore"
	"riptide/internal/request"
)

func (c *CountingConn) Read(b []byte) (int, error) {
	valid, info := keystore.KeyStoreInstance.KeyExists(c.key)
	if !valid {
		_ = c.Conn.Close()
		return 0, fmt.Errorf("key %s not found", c.key)
	}
	// If connection authenticated via IP, ensure client's IP is still authorized
	if c.rv != nil && c.rv.AuthByIP {
		if info == nil || !info.IPs[c.rv.AuthClientIP] {
			_ = c.Conn.Close()
			return 0, fmt.Errorf("ip %s not authorized for key %s", c.rv.AuthClientIP, c.key)
		}
	}

	n, err := c.Conn.Read(b)
	if err != nil {
		return n, err
	}
	if err := Stats.AddData(c.key, int64(n)); err != nil {
		return n, err // Let the caller handle the error
	}

	return n, nil
}

func (c *CountingConn) Write(b []byte) (int, error) {
	valid, info := keystore.KeyStoreInstance.KeyExists(c.key)
	if !valid {
		_ = c.Conn.Close()
		return 0, fmt.Errorf("key %s not found", c.key)
	}
	// If connection authenticated via IP, ensure client's IP is still authorized
	if c.rv != nil && c.rv.AuthByIP {
		if info == nil || !info.IPs[c.rv.AuthClientIP] {
			_ = c.Conn.Close()
			return 0, fmt.Errorf("ip %s not authorized for key %s", c.rv.AuthClientIP, c.key)
		}
	}
	n, err := c.Conn.Write(b)
	if err != nil {
		return n, err
	}

	if err := Stats.AddData(c.key, int64(n)); err != nil {
		c.Conn.Close() // Close the connection properly
		return n, err
	}

	return n, nil
}

func CreateCountingConn(conn net.Conn, rv *request.Request) *CountingConn {
	return &CountingConn{Conn: conn, key: rv.KeyInfo.Key, rv: rv}
}
