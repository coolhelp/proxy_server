package utils

import (
	"net"
	"time"
)

// PeekClientHelloSNI attempts to read the initial TLS ClientHello from conn and extract
// the SNI (server_name) value. It reads up to maxBytes with a read deadline of timeout.
// It returns the extracted SNI (empty if not present), the buffered bytes read (to be
// forwarded to the upstream connection), a boolean indicating whether parsing succeeded
// (ok), and an error for I/O problems.
func PeekClientHelloSNI(conn net.Conn, timeout time.Duration, maxBytes int) (sni string, buf []byte, ok bool, err error) {
	if maxBytes < 5 {
		maxBytes = 5
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})

	buf = make([]byte, 0, maxBytes)
	// Read at least the TLS record header first
	recordHdr := make([]byte, 5)
	if _, err = readFullWithCap(conn, &buf, recordHdr, maxBytes); err != nil {
		return "", buf, false, err
	}

	// TLS record type 0x16 (handshake)
	if recordHdr[0] != 0x16 {
		return "", buf, false, nil
	}
	// Total record length
	recLen := int(recordHdr[3])<<8 | int(recordHdr[4])
	// Cap to maxBytes
	need := 5 + recLen
	if need > maxBytes {
		need = maxBytes
	}
	remaining := need - len(buf)
	if remaining > 0 {
		more := make([]byte, remaining)
		if _, err = readFullWithCap(conn, &buf, more, maxBytes); err != nil {
			return "", buf, false, err
		}
	}

	// Parse ClientHello inside the record payload
	p := buf[5:]
	if len(p) < 4 {
		return "", buf, false, nil
	}
	// Handshake type 0x01 (ClientHello)
	if p[0] != 0x01 {
		return "", buf, false, nil
	}
	// Handshake length (3 bytes)
	hLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if len(p) < 4+hLen {
		// Not enough data buffered; best effort only
		return "", buf, false, nil
	}
	q := p[4:]
	if len(q) < 2+32+1 {
		return "", buf, false, nil
	}
	// skip client_version(2), random(32)
	q = q[2+32:]
	// session_id
	sidLen := int(q[0])
	q = q[1:]
	if len(q) < sidLen+2 {
		return "", buf, false, nil
	}
	q = q[sidLen:]
	// cipher_suites
	cipherLen := int(q[0])<<8 | int(q[1])
	q = q[2:]
	if len(q) < cipherLen+1 {
		return "", buf, false, nil
	}
	q = q[cipherLen:]
	// compression_methods
	compLen := int(q[0])
	q = q[1:]
	if len(q) < compLen+2 {
		return "", buf, false, nil
	}
	q = q[compLen:]
	// extensions
	extLen := int(q[0])<<8 | int(q[1])
	q = q[2:]
	if len(q) < extLen {
		return "", buf, false, nil
	}
	ext := q[:extLen]
	for len(ext) >= 4 {
		eType := int(ext[0])<<8 | int(ext[1])
		eLen := int(ext[2])<<8 | int(ext[3])
		ext = ext[4:]
		if eLen > len(ext) {
			break
		}
		edata := ext[:eLen]
		ext = ext[eLen:]
		// server_name extension type 0
		if eType == 0 && len(edata) >= 5 {
			listLen := int(edata[0])<<8 | int(edata[1])
			ls := edata[2:]
			if listLen > len(ls) {
				continue
			}
			// Iterate server_name list entries
			for l := ls[:listLen]; len(l) >= 3; {
				nType := l[0]
				nLen := int(l[1])<<8 | int(l[2])
				l = l[3:]
				if nLen > len(l) {
					break
				}
				if nType == 0 { // host_name
					return string(l[:nLen]), buf, true, nil
				}
				l = l[nLen:]
			}
		}
	}

	return "", buf, true, nil
}

// readFullWithCap reads len(dst) bytes from conn into dst, appends them into *buf up
// to maxBytes, and returns the number of bytes read and potential error.
func readFullWithCap(conn net.Conn, buf *[]byte, dst []byte, maxBytes int) (int, error) {
	n := 0
	for n < len(dst) {
		m, err := conn.Read(dst[n:])
		n += m
		if m > 0 {
			rem := maxBytes - len(*buf)
			if rem > 0 {
				appendLen := m
				if appendLen > rem {
					appendLen = rem
				}
				*buf = append(*buf, dst[n-m:n-m+appendLen]...)
			}
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
