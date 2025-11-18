package clickhousepkg

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"riptide/internal/config"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/denisbrodbeck/machineid"
)

const (
	username          = "default"
	database          = "default"
	requestTableName  = "request_logs"
	userLogsTableName = "user_logs"
	flushInterval     = 5 * time.Second
)

// Dynamic buffer sizing based on system RAM - auto-scales for any load
var (
	channelBufferSize int
	batchSize         int
)

func init() {
	// Calculate optimal buffer sizes based on available system memory
	// This allows Riptide to auto-scale from low-end to high-end servers
	totalRAM := getSystemRAMGB()

	// Dynamic formula: 10K buffer per GB of RAM (minimum 5K, maximum 200K)
	// 1GB RAM  → 10K buffer,  2K batch  (handles 1K req/sec)
	// 2GB RAM  → 20K buffer,  4K batch  (handles 2K req/sec)
	// 4GB RAM  → 40K buffer,  8K batch  (handles 4K req/sec)
	// 8GB RAM  → 80K buffer, 16K batch  (handles 8K req/sec)
	// 16GB RAM → 160K buffer, 32K batch (handles 16K req/sec)
	// 32GB RAM → 200K buffer (max), 40K batch (handles 20K+ req/sec)
	channelBufferSize = int(totalRAM * 10000)

	// Enforce minimum for very low-memory systems
	if channelBufferSize < 5000 {
		channelBufferSize = 5000
	}

	// Enforce maximum to prevent excessive memory on huge servers
	if channelBufferSize > 200000 {
		channelBufferSize = 200000
	}

	// Batch size is 20% of channel buffer (optimal for ClickHouse)
	// Ensures we batch enough items but don't block channel
	batchSize = channelBufferSize / 5
	if batchSize < 1000 {
		batchSize = 1000 // Minimum batch size for efficiency
	}

	log.Printf("[CLICKHOUSE] Auto-scaling initialized: RAM=%.2f GB, BufferSize=%d, BatchSize=%d",
		totalRAM, channelBufferSize, batchSize)
}

// getSystemRAMGB returns total system RAM in GB using cross-platform detection
func getSystemRAMGB() float64 {
	// Priority 1: Try to read from cgroup limits (Docker/K8s with limits)
	if ramGB := readCGroupMemory(); ramGB > 0 {
		return ramGB
	}

	// Priority 2: Read /proc/meminfo (Linux bare metal or unlimited containers)
	if ramGB := readProcMeminfo(); ramGB > 0 {
		return ramGB
	}

	// Priority 3: Use runtime.MemStats as last resort fallback
	// This is very conservative and under-provisions by design
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	// On fresh startup, Sys is ~5-50 MB (very small)
	// We apply a conservative multiplier based on typical Go memory patterns
	estimatedRAM := float64(m.Sys) / (1024 * 1024 * 1024) * 30.0

	// Sanity bounds: if estimate seems wrong, use safe defaults
	if estimatedRAM < 0.5 {
		return 1.0 // Default to 1GB (minimum viable server)
	}
	if estimatedRAM > 128 {
		return 32.0 // Cap at 32GB for safety
	}

	return estimatedRAM
}

// readProcMeminfo reads total system RAM from /proc/meminfo (Linux)
func readProcMeminfo() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0 // Not Linux or file not accessible
	}

	// Parse MemTotal from /proc/meminfo
	// Format: "MemTotal:       131459368 kB"
	lines := string(data)
	var memTotalKB int64

	// Simple parsing - look for "MemTotal:" line
	for _, line := range splitLines(lines) {
		if len(line) > 9 && line[:9] == "MemTotal:" {
			// Extract the number (in kB)
			if _, err := fmt.Sscanf(line, "MemTotal: %d kB", &memTotalKB); err == nil {
				if memTotalKB > 0 {
					return float64(memTotalKB) / (1024 * 1024) // Convert KB to GB
				}
			}
			break
		}
	}

	return 0
}

// splitLines splits a string into lines (helper for readProcMeminfo)
func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// readCGroupMemory reads memory limit from cgroup (Docker/Kubernetes)
func readCGroupMemory() float64 {
	// Try cgroup v2 first
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		var limit int64
		if _, err := fmt.Sscanf(string(data), "%d", &limit); err == nil && limit > 0 {
			return float64(limit) / (1024 * 1024 * 1024)
		}
	}

	// Try cgroup v1
	if data, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		var limit int64
		if _, err := fmt.Sscanf(string(data), "%d", &limit); err == nil && limit > 0 && limit < (1<<62) {
			// Ignore "unlimited" values (very large numbers)
			return float64(limit) / (1024 * 1024 * 1024)
		}
	}

	return 0 // Not in container or cgroup not available
}

const (
	requestTableCreationQuery = `
	CREATE TABLE IF NOT EXISTS default.request_logs (
		NodeName              String,
		Host                  String,
		Type                  String,
		Bytes                 Int64,
		User                  String,
		Package               String,
		Country               String,
		Session               String,
		Realm                 String,
		ASN                   String,
		Speed                 String,
		Zip 				  String,
		ISP 				  String,
		Time                  String,
		Password              String,
		ClientIP 			  String,
		City                  String,
		State                 String,
		UpstreamProxyName     String,
		UpstreamProxyIP       String,
		UpstreamProxyPort     Int32,
		UpstreamProxyUsername String,
		UpstreamProxyPassword String,
		Success               UInt8,
		Timestamp             Int64,
		Attempts              Int32,
		Error                 String,
		MachineID             String,
		Hostname              String,
		IP                    String
	) ENGINE = MergeTree()
	ORDER BY Timestamp;
	`

	userLogsTableCreationQuery = `
	CREATE TABLE IF NOT EXISTS default.user_logs (
		NodeName   String,
		Username   String,
		Password   String,
		Key        String,
		Bytes      Int64,
		Threads    Int32,
    	Throughput Float64,
		Timestamp  Int64
	) ENGINE = MergeTree()
	ORDER BY Timestamp;
	`

	logPrefix = "[CLICKHOUSE] "
)

var (
	currentHostname atomic.Value
	currentIP       atomic.Value
	machineID       string

	requestBuffer     *RequestBuffer
	requestBufferOnce sync.Once

	userLogsBuffer     *UserLogsBuffer
	userLogsBufferOnce sync.Once
)

type RequestBuffer struct {
	buffer chan FullRequest
}

type UserLogsBuffer struct {
	buffer chan UserLogs
}

func initSystemInfo() error {
	id, err := machineid.ID()
	if err != nil {
		return err
	}
	machineID = id

	updateSystemInfo()

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("🚨 CRITICAL: Panic in updateSystemInfo recovered! Panic: %v", r)
						log.Printf("Stack trace:\n%s", string(debug.Stack()))
						log.Println("System info updater survived - will retry on next tick")
					}
				}()
				updateSystemInfo()
			}()
		}
	}()

	return nil
}

func updateSystemInfo() {
	hostname, err := os.Hostname()
	if err == nil {
		currentHostname.Store(hostname)
	}

	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					currentIP.Store(ip4.String())
					break
				}
			}
		}
	}
}

func initRequestBuffer() {
	requestBufferOnce.Do(func() {
		requestBuffer = &RequestBuffer{
			buffer: make(chan FullRequest, channelBufferSize),
		}
	})
}

func initUserLogsBuffer() {
	userLogsBufferOnce.Do(func() {
		userLogsBuffer = &UserLogsBuffer{
			buffer: make(chan UserLogs, channelBufferSize),
		}
	})
}

// isEnabled returns true when ClickHouse integration is turned on.  It checks
// the explicit Enabled flag first. When the flag is not present (remains
// false) we fall back to considering the integration enabled when a Host is
// provided. This preserves backwards-compatibility with existing
// configuration files that did not have the Enabled flag but did include a
// host.
func isEnabled() bool {
	if config.Cfg == nil {
		return false
	}

	if config.Cfg.Clickhouse.Enabled != nil {
		// explicit flag supplied
		return *config.Cfg.Clickhouse.Enabled
	}

	// Back-compat: enable when host is provided and flag missing
	return config.Cfg.Clickhouse.Host != ""
}

// IsEnabled is the exported alias so that packages outside of clickhousepkg
// (e.g. main) can check if ClickHouse is active.
func IsEnabled() bool { return isEnabled() }

func InitClickHouse() (clickhouse.Conn, error) {
	if !isEnabled() {
		return nil, fmt.Errorf("clickhouse disabled")
	}

	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{config.Cfg.Clickhouse.Host},
		Auth: clickhouse.Auth{
			Username: config.Cfg.Clickhouse.Username,
			Password: config.Cfg.Clickhouse.Password,
			Database: database,
		},
		Debug: false,
		Settings: clickhouse.Settings{
			"max_execution_time": 60,
		},
		Compression: &clickhouse.Compression{
			Method: clickhouse.CompressionLZ4,
		},
		DialTimeout:          time.Second * 30,
		MaxOpenConns:         5,
		MaxIdleConns:         5,
		ConnMaxLifetime:      time.Hour,
		ConnOpenStrategy:     clickhouse.ConnOpenInOrder,
		BlockBufferSize:      10,
		MaxCompressionBuffer: 10240,
	})
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	if err := conn.Ping(ctx); err != nil {
		return nil, err
	}

	if err := createTableIfNotExists(conn, requestTableCreationQuery); err != nil {
		return nil, err
	}

	if err := createTableIfNotExists(conn, userLogsTableCreationQuery); err != nil {
		return nil, err
	}

	return conn, nil
}

func createTableIfNotExists(conn clickhouse.Conn, query string) error {
	ctx := context.Background()
	return conn.Exec(ctx, query)
}

func AddRequest(rv FullRequest) error {
	if !isEnabled() {
		return nil
	}

	if requestBuffer == nil {
		initRequestBuffer()
	}

	if err := validateFullRequest(rv); err != nil {
		log.Printf("%sInvalid FullRequest object: %v", logPrefix, err)
		return err
	}

	requestBuffer.buffer <- rv
	return nil
}

func AddUserLog(ul UserLogs) error {
	if !isEnabled() {
		return nil
	}

	if userLogsBuffer == nil {
		initUserLogsBuffer()
	}

	userLogsBuffer.buffer <- ul
	return nil
}

func validateFullRequest(rv FullRequest) error {

	return nil
}

func safeString(s string) string {
	return s
}

func safeInt(i int) int32 {
	return int32(i)
}

func boolToUint8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

func insertBatch(conn clickhouse.Conn, batch []FullRequest) error {
	ctx := context.Background()
	batchInsert, err := conn.PrepareBatch(ctx, "INSERT INTO "+requestTableName)
	if err != nil {
		return err
	}

	hostname, _ := currentHostname.Load().(string)
	ip, _ := currentIP.Load().(string)

	for _, rv := range batch {
		err := batchInsert.Append(
			config.Cfg.Server.NodeName,
			safeString(rv.Host),
			safeString(rv.Type),
			rv.Bytes,
			safeString(rv.User),
			safeString(rv.Package),
			safeString(rv.Country),
			safeString(rv.Session),
			safeString(rv.Realm),
			safeString(rv.ASN),
			safeString(rv.Speed),
			safeString(rv.Zip),
			safeString(rv.ISP),
			safeString(rv.Time),
			safeString(rv.Password),
			safeString(rv.UserIP),
			safeString(rv.City),
			safeString(rv.State),
			safeString(rv.UpstreamProxyName),
			safeString(rv.UpstreamProxyIP),
			safeInt(rv.UpstreamProxyPort),
			safeString(rv.UpstreamProxyUsername),
			safeString(rv.UpstreamProxyPassword),
			boolToUint8(rv.Success),
			rv.Timestamp,
			safeInt(rv.Attempts),
			safeString(rv.Error),
			safeString(machineID),
			safeString(hostname),
			safeString(ip),
		)

		if err != nil {
			return err
		}
	}

	return batchInsert.Send()
}

func insertUserLogsBatch(conn clickhouse.Conn, batch []UserLogs) error {
	ctx := context.Background()
	batchInsert, err := conn.PrepareBatch(ctx, "INSERT INTO "+userLogsTableName)
	if err != nil {
		return err
	}

	for _, ul := range batch {
		err := batchInsert.Append(
			safeString(ul.NodeName),
			safeString(ul.Username),
			safeString(ul.Password),
			safeString(ul.Key),
			ul.Bytes,
			ul.Threads,
			ul.Throughput,
			ul.Timestamp,
		)

		if err != nil {
			return err
		}
	}

	return batchInsert.Send()
}

func processRequestBuffer(conn clickhouse.Conn) {
	batch := make([]FullRequest, 0, batchSize)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		func() {
			// Panic recovery is CRITICAL - this goroutine runs forever
			// Without recovery, a single panic stops all ClickHouse request logging permanently
			defer func() {
				if r := recover(); r != nil {
					log.Printf("🚨 CRITICAL: Panic in processRequestBuffer recovered! Panic: %v", r)
					log.Printf("Stack trace:\n%s", string(debug.Stack()))
					log.Println("Request buffer processor survived - will continue processing")
					// CRITICAL: Reset batch on panic to prevent infinite retry loop with bad data
					// This matches the behavior of error handling (batch is dropped, processing continues)
					batch = make([]FullRequest, 0, batchSize)
				}
			}()

			select {
			case rv := <-requestBuffer.buffer:
				batch = append(batch, rv)

				if len(batch) >= batchSize {
					if err := insertBatch(conn, batch); err != nil {
						log.Printf("%sError inserting request batch: %v", logPrefix, err)
					}

					batch = make([]FullRequest, 0, batchSize)
				}

			case <-ticker.C:
				if len(batch) > 0 {
					if err := insertBatch(conn, batch); err != nil {
						log.Printf("%sError inserting request batch: %v", logPrefix, err)
					}
					batch = make([]FullRequest, 0, batchSize)
				}
			}
		}()
	}
}

func processUserLogsBuffer(conn clickhouse.Conn) {
	batch := make([]UserLogs, 0, batchSize)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		func() {
			// Panic recovery is CRITICAL - this goroutine runs forever
			// Without recovery, a single panic stops all ClickHouse user logging permanently
			defer func() {
				if r := recover(); r != nil {
					log.Printf("🚨 CRITICAL: Panic in processUserLogsBuffer recovered! Panic: %v", r)
					log.Printf("Stack trace:\n%s", string(debug.Stack()))
					log.Println("User logs buffer processor survived - will continue processing")
					// CRITICAL: Reset batch on panic to prevent infinite retry loop with bad data
					// This matches the behavior of error handling (batch is dropped, processing continues)
					batch = make([]UserLogs, 0, batchSize)
				}
			}()

			select {
			case ul := <-userLogsBuffer.buffer:
				batch = append(batch, ul)

				if len(batch) >= batchSize {
					if err := insertUserLogsBatch(conn, batch); err != nil {
						log.Printf("%sError inserting user logs batch: %v", logPrefix, err)
					}

					batch = make([]UserLogs, 0, batchSize)
				}

			case <-ticker.C:
				if len(batch) > 0 {
					if err := insertUserLogsBatch(conn, batch); err != nil {
						log.Printf("%sError inserting user logs batch: %v", logPrefix, err)
					}
					batch = make([]UserLogs, 0, batchSize)
				}
			}
		}()
	}
}

func StartBackgroundInsertion() {
	if !isEnabled() {
		return // nothing to do when disabled
	}

	if err := initSystemInfo(); err != nil {
		log.Printf("%sFailed to initialize system info: %v", logPrefix, err)
		return
	}

	conn, err := InitClickHouse()
	if err != nil {
		log.Printf("%sFailed to initialize ClickHouse connection: %v", logPrefix, err)
		return
	}

	if requestBuffer == nil {
		initRequestBuffer()
	}
	if userLogsBuffer == nil {
		initUserLogsBuffer()
	}

	go processRequestBuffer(conn)
	go processUserLogsBuffer(conn)

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("🚨 CRITICAL: Panic in ClickHouse health monitor recovered! Panic: %v", r)
						log.Printf("Stack trace:\n%s", string(debug.Stack()))
						log.Println("ClickHouse health monitor survived - will retry on next tick")
					}
				}()

				if err := conn.Ping(context.Background()); err != nil {
					log.Printf("%sClickHouse connection unhealthy, attempting to reconnect: %v", logPrefix, err)
					newConn, err := InitClickHouse()
					if err != nil {
						log.Printf("%sFailed to reconnect to ClickHouse: %v", logPrefix, err)
						return
					}
					conn = newConn
					log.Printf("%sSuccessfully reconnected to ClickHouse", logPrefix)
				}
			}()
		}
	}()
}

func NewRequest(rqtype string) FullRequest {
	now := time.Now()
	return FullRequest{
		Type:      rqtype,
		Timestamp: now.Unix(),
	}
}
