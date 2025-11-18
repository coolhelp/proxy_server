package acl

import (
	"strings"
)

func ComputeKey(username, password, packageName, APIName string) string {
	var builder strings.Builder
	builder.Grow(len(packageName) + len(username) + len(password) + 2)
	builder.WriteString(packageName)
	builder.WriteByte(':')
	builder.WriteString(username)
	builder.WriteByte(':')
	builder.WriteString(password)
	builder.WriteByte(':')
	builder.WriteString(APIName)
	return builder.String()
}
