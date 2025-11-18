package statuscode

var (
	Status407ProxyAuth = []byte(
		"HTTP/1.1 407 Proxy Authentication Required\r\n" +
			"proxy-authenticate: basic\r\n" +
			"\r\n" +
			"Error 407: Proxy Authentication Required. Your username or password is incorrect or your plan expired.\r\n",
	)

	Status407NoData = []byte(
		"HTTP/1.1 407 Proxy Authentication Required\r\n" +
			"proxy-authenticate: basic\r\n" +
			"\r\n" +
			"Error 407: Proxy Authentication Required. You have no more data available on your current plan.\r\n",
	)

	Status400BadRequest = []byte(
		"HTTP/1.1 400 Bad Request\r\n" +
			"\r\n" +
			"Error 400: Bad Request. The server could not understand the request due to malformed syntax.\r\n",
	)

	Status500InternalServerError = []byte(
		"HTTP/1.1 500 Internal Server Error\r\n" +
			"\r\n" +
			"Error 500: Internal Server Error. The server encountered an unexpected condition that prevented it from fulfilling the request.\r\n",
	)

	Status403Forbidden = []byte(
		"HTTP/1.1 403 Forbidden\r\n" +
			"\r\n" +
			"Error 403: Forbidden. Access is denied: You are not allowed to use the proxy to access this target.\r\n",
	)

	Status429TooManyRequests = []byte(
		"HTTP/1.1 429 Too Many Requests\r\n" +
			"\r\n" +
			"Error 429: Too Many Requests. You have exceeded your rate limit. Please try again later.\r\n",
	)

	Status503ServiceUnavailable = []byte(
		"HTTP/1.1 503 Service Unavailable\r\n" +
			"Retry-After: 5\r\n" +
			"\r\n" +
			"Error 503: Service Unavailable. The proxy is temporarily unable to process requests.\r\n",
	)
)
