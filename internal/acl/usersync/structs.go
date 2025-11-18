package usersync

type Whitelist struct {
	ID            int    `json:"id"`
	SubUserPlanID int    `json:"sub_user_plan_id"`
	Type          string `json:"type"`
	Value         string `json:"value"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type Blacklist struct {
	ID        int    `json:"id"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type IPAuth struct {
	ID            int    `json:"id"`
	SubUserPlanID int    `json:"sub_user_plan_id"`
	IPAddress     string `json:"ip_address"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type Plan struct {
	ID            int         `json:"id"`
	SubUserID     int         `json:"sub_user_id"`
	ProxyTypeID   string      `json:"proxy_type_id"`
	MaxBytes      *int64      `json:"max_bytes"`
	BytesUsed     *int64      `json:"bytes_used"`
	MaxThreads    *int64      `json:"max_threads"`
	MaxThroughput *int64      `json:"max_throughput"`
	StartDate     string      `json:"start_date"`
	EndDate       *string     `json:"end_date"`
	Status        string      `json:"status"`
	CreatedAt     string      `json:"created_at"`
	UpdatedAt     string      `json:"updated_at"`
	Blacklists    []Blacklist `json:"blacklists"`
	Whitelists    []Whitelist `json:"whitelist"`
	IPAuths       []IPAuth    `json:"ip_auths"`
}

type User struct {
	ID            int    `json:"id"`
	ParentUserID  int    `json:"parent_user_id"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	ProxyUsername string `json:"proxy_username"`
	ProxyPassword string `json:"proxy_password"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	Plans         []Plan `json:"plans"`
	APIName       string
}
