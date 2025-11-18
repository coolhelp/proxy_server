package request

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"riptide/internal/acl/keystore"
	"riptide/internal/acl/threadcap"
	clickhousepkg "riptide/pkg/clickhouse"
)

type Request struct {
	Host               string
	Type               string
	RawRequest         *http.Request
	Credentials        credentials
	UpstreamProxy      UpstreamProxy
	FullRequest        clickhousepkg.FullRequest
	ConcurrencyCounter *threadcap.ConcurrencyCounter
	KeepAlive          bool // New field to determine whether to keep the connection alive
	KeyInfo            *keystore.KeyInfo
	Reader             *bufio.Reader
	Writer             *bufio.Writer
	Timestamp          int64
	Conn               net.Conn
	Ctx                context.Context
	Cancel             context.CancelFunc
	UpstreamProxyKey   string
	// AuthByIP indicates whether this request was authenticated via IP allowlist
	AuthByIP bool
	// AuthClientIP stores the client IP used during IP authentication (XFF-aware for HTTP)
	AuthClientIP string
}
type ProxyConn struct {
	Conn net.Conn
}

type credentials struct {
	User       string
	Package    string
	Country    string
	Session    string
	Realm      string
	ASN        string
	Speed      string
	Time       string
	Password   string
	City       string
	State      string
	Type       string
	Identifier string
	Timeout    int
	Pool       string
	Zip        string
	ISP        string
}
type UpstreamProxy struct {
	Name        string
	id          int
	IP          string
	Socks5      bool
	Port        int
	Username    string
	RequireAuth bool
	Password    string
}
