package errors

import (
	"errors"
)

var (
	NoAuthHeader                         = errors.New("no auth header")
	KeyNotFoundInKeystore                = errors.New("key not found in keystore")
	BadRequest                           = errors.New("bad request")
	BlacklistedDomain                    = errors.New("domain is blacklisted")
	InternalServerError                  = errors.New("internal server error")
	FailedToGetConcurrencyCounter        = errors.New("failed to get concurrency counter")
	TooManyRequests                      = errors.New("too many requests")
	FailedSocks5Handshake                = errors.New("failed socks5 handshake")
	FailedToParseTarget                  = errors.New("failed to parse socks5 target")
	FailedToAuthenticateByIPSocks5       = errors.New("failed to authenticate by ip socks5")
	FailedToAuthenticateByUserPassSocks5 = errors.New("failed to authenticate by user pass socks5")
	FailedToReadFromConn                 = errors.New("failed to read from conn")
	Socks5VersionNotSupported            = errors.New("socks5 version not supported")
	DataLengthTooShort                   = errors.New("data length too short")
	ErrNoProviderFound                   = errors.New("no upstream provider found for the given package")
	ErrNoIPFound                         = errors.New("no IP addresses available for the selected upstream provider")
	ErrDNSLookupFailed                   = errors.New("DNS lookup failed for the given IP")
	ErrInvalidUpstreamConfig             = errors.New("invalid upstream provider configuration")
)
