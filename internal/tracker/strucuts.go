package tracker

import (
	"net"
	"riptide/internal/request"
	"riptide/internal/statistics"
	"sync"
)

var Stats *statistics.Statistics

type CountingConn struct {
	net.Conn
	BytesRead int64
	key       string
	rv        *request.Request
	mu        sync.Mutex // Add a mutex
}

func init() {
	Stats = statistics.GetStatistics()
}
