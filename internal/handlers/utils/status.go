package utils

import (
	"net"
)

func WriteStatus(conn net.Conn, status []byte) {
	conn.Write(status)
}
