package clickhousepkg

type FullRequest struct {
	NodeName              string
	Host                  string
	Type                  string
	Bytes                 int64
	User                  string
	Package               string
	Country               string
	Session               string
	Zip                   string
	ISP                   string
	Realm                 string
	ASN                   string
	Speed                 string
	Time                  string
	Password              string
	City                  string
	State                 string
	UpstreamProxyName     string
	UpstreamProxyIP       string
	UpstreamProxyPort     int
	UpstreamProxyUsername string
	UpstreamProxyPassword string
	Success               bool
	Timestamp             int64
	Attempts              int
	Error                 string
	UserIP                string
}

// UserLogs represents the structure for user logs
type UserLogs struct {
	NodeName   string
	Username   string
	Password   string
	Key        string
	Bytes      int64
	Threads    int32
	Throughput float64
	Timestamp  int64
}
