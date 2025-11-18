package statuscode

const socksVer5 = 0x05

var (
	StatusRequestGranted            = []byte{socksVer5, 0x00}
	StatusGeneralFailure            = []byte{socksVer5, 0x01}
	StatusConnectionNotAllowed      = []byte{socksVer5, 0x02}
	StatusNetworkUnreachable        = []byte{socksVer5, 0x03}
	StatusHostUnreachable           = []byte{socksVer5, 0x04}
	StatusConnectionRefused         = []byte{socksVer5, 0x05}
	StatusTTLExpired                = []byte{socksVer5, 0x06}
	StatusCommandNotSupported       = []byte{socksVer5, 0x07}
	StatusAddressTypeNotSupported   = []byte{socksVer5, 0x08}
	StatusNoAcceptableMethodsSocks5 = []byte{socksVer5, 0xff}
)
