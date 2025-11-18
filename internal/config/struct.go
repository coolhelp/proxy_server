package config

type APIConfig struct {
	Name           string      `json:"name"`
	BaseURL        string      `json:"base-url"`
	DefaultPackage string      `json:"default-package"`
	APIKey         string      `json:"api-key"`
	Legacy         bool        `json:"legacy"`
	Ports          ServerPorts `json:"ports"`
}

type ServerPorts struct {
	UserPass string `json:"userpass"`
	IpAuth   string `json:"ipauth"`
}
type ServerConfig struct {
	Logging        string      `json:"logging"`
	SniCheck       bool        `json:"sni-check"`
	Inflation      int         `json:"inflation"`
	UpdateInterval int         `json:"update-interval"`
	Retry          RetryConfig `json:"retries"`
	NodeName       string      `json:"node-name"`
	SourceIPs      []string    `json:"source-ips"`
}
type ClickhouseConfig struct {
	// Enabled indicates whether ClickHouse integration should be used. When
	// omitted (null), the application falls back to enabling ClickHouse if a
	// non-empty host is provided. A value of false disables ClickHouse even
	// when a host is configured.
	Enabled  *bool  `json:"enabled"`
	Host     string `json:"host"`
	Username string `json:"username"`
	Password string `json:"password"`
}
type RetryConfig struct {
	MaxRetries int `json:"max-retries"`
	Timeout    int `json:"timeout"`
}
type UpstreamProvider struct {
	Name             string            `json:"name"`
	IPs              []string          `json:"ips"`
	User             string            `json:"user"`
	Password         string            `json:"password"`
	Weight           int               `json:"weight"`
	FormatIn         string            `json:"format-in"`
	Package          string            `json:"package"`
	Mapping          map[string]string `json:"mapping"`
	Separator        string            `json:"separator"`
	AllowedCountries []string          `json:"allowed-countries"`
}

type Config struct {
	API        []APIConfig        `json:"api"`
	Server     ServerConfig       `json:"server"`
	Subnets    []string           `json:"subnets"`
	Ipv6       []string           `json:"ipv6"`
	Upstream   []UpstreamProvider `json:"upstream"`
	Clickhouse ClickhouseConfig   `json:"clickhouse"`
}
