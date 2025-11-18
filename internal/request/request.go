package request

import (
	"context"
	"net"
	clickhousepkg "riptide/pkg/clickhouse"
	"time"
)

func NewRequest(conn net.Conn, connType string) Request {
	ctx, cancel := context.WithCancel(context.Background())
	return Request{
		FullRequest: clickhousepkg.NewRequest(connType),
		Conn:        conn,
		Timestamp:   time.Now().Unix(),
		Type:        connType,
		Ctx:         ctx,
		Cancel:      cancel,
	}
}

func NewProxyConn(conn net.Conn) ProxyConn {
	return ProxyConn{
		Conn: conn,
	}
}

func (r *Request) Close() error {
	if !r.KeepAlive {
		_ = r.Conn.Close()
	}
	return nil
}

func (r *ProxyConn) Close() error {
	_ = r.Conn.Close()
	return nil
}
