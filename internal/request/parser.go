package request

import (
	"encoding/base64"
	"fmt"
	"strings"
)

func (creds *credentials) ParseAuthentication(auth string, encoded bool) {
	if len(auth) > 6 && strings.HasPrefix(auth, "Basic ") {
		auth = auth[6:]
	}

	var decodedString string
	if encoded {
		decodedBytes, err := base64.StdEncoding.DecodeString(auth)
		if err != nil {
			return
		}
		decodedString = string(decodedBytes)
	} else {
		decodedString = auth
	}

	// Split the decoded string into user and password.
	fields, user, password := parseProxyString(decodedString)
	creds.User = user
	creds.Password = password

	// Update credentials based on additional fields.
	for key, value := range fields {
		switch key {
		case "password":
			creds.Password = value
		case "session":
			creds.Session = value
		case "package":
			creds.Package = value
		case "country":
			creds.Country = value
		case "city":
			creds.City = value
		case "state":
			creds.State = value
		case "asn":
			creds.ASN = value
		case "zip":
			creds.Zip = value
		case "isp":
			creds.ISP = value
		case "type":
			creds.Type = value
		case "identifier":
			creds.Identifier = value
		case "realm":
			creds.Realm = value
		case "pool":
			creds.Pool = value
		case "speed":
			creds.Speed = value
		case "time":
			creds.Time = value
		}
	}
}

// parseProxyString parses the proxy authentication string into fields, user, and password.
func parseProxyString(proxyString string) (map[string]string, string, string) {
	parts := strings.SplitN(proxyString, ":", 2)
	userPart := parts[0]
	password := ""
	if len(parts) > 1 {
		password = parts[1]
	}

	// Split the user part into key-value pairs.
	pairs := strings.Split(userPart, "-")
	fields := make(map[string]string, len(pairs)/2)
	user := pairs[0]

	// Parse the key-value pairs.
	for i := 1; i < len(pairs)-1; i += 2 {
		fields[pairs[i]] = pairs[i+1]
	}

	return fields, user, password
}

func ExtractPackageType(key string) (string, error) {
	firstColon := strings.IndexByte(key, ':')
	if firstColon == -1 {
		return "", fmt.Errorf("invalid key format")
	}
	return key[:firstColon], nil
}
