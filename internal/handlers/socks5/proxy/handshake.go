package proxy

import (
	"bufio"
	"errors"
	"io"
	"riptide/internal/common"
	"riptide/internal/handlers/utils"
	"riptide/internal/request"
	"riptide/pkg/statuscode"
)

const socksVer5 = 0x05

var (
	errVer           = errors.New("SOCKS version not supported")
	errAuthExtraData = errors.New("SOCKS authentication received extra data")
)

// HandShake performs the SOCKS5 method negotiation and returns the selected method.
// 0x02 -> username/password, 0x00 -> no-auth, 0xff -> no acceptable methods
func HandShake(rv *request.Request, reader *bufio.Reader, params common.SocketParams) (byte, error) {
	buf := make([]byte, 258)

	// Read the first 2 bytes (version and number of methods)
	n, err := io.ReadFull(reader, buf[:2])
	if err != nil {
		return 0x00, err
	}

	// Check for SOCKS5 version
	if buf[0] != socksVer5 {
		return 0x00, errVer
	}

	nmethods := int(buf[1]) // Number of methods
	totalMsgLen := nmethods + 2

	// Read the rest of the message, if necessary
	if nmethods > 0 && n < totalMsgLen {
		if _, err := io.ReadFull(reader, buf[2:totalMsgLen]); err != nil {
			return 0x00, err
		}
	}
	if n > totalMsgLen {
		return 0x00, errAuthExtraData
	}

	// Select method: prefer username/password (0x02) if offered; else no-auth (0x00) if offered; else 0xff.
	selected := selectAuthMethod(buf[2:totalMsgLen])
	var response []byte
	switch selected {
	case 0x02:
		response = statuscode.StatusConnectionNotAllowed // 0x05 0x02
	case 0x00:
		response = statuscode.StatusRequestGranted // 0x05 0x00
	default:
		response = statuscode.StatusNoAcceptableMethodsSocks5 // 0x05 0xff
	}
	utils.WriteStatus(rv.Conn, response)
	return selected, nil
}

func selectAuthMethod(methods []byte) byte {
	var hasUserPass bool
	var hasNoAuth bool
	for _, method := range methods {
		if method == 0x02 {
			hasUserPass = true
		}
		if method == 0x00 {
			hasNoAuth = true
		}
	}
	if hasUserPass {
		return 0x02
	}
	if hasNoAuth {
		return 0x00
	}
	return 0xff
}
