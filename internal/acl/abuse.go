// abuse.go: windowed IP abuse tracker for unauthenticated attempts.
//
// Summary:
//   - Maintains per-IP counters in a tumbling window of length RateWindow.
//   - On window expiry, blocks the IP for BlockDuration iff failures > RateThreshold and successes == 0.
//   - Any success within the active window prevents blocking for that window.
//   - Block state is kept in-memory and checked via IsIPBlocked.
//   - When blocking, kernel-level rules silently handle abusive clients via early
//     raw-table PREROUTING DROP to minimize CPU/RAM under massive load.
//
// Persistence:
//   - Block events are merged into an in-memory cache and periodically flushed
//     to blocked_ips.txt as a single JSON object: ip -> {block_time, count, reason}.
//   - File writes are throttled; the block count is incremented exactly once per block.
//
// Tunables: RateThreshold, RateWindow, BlockDuration.
//
// Concurrency:
// - ipStates is protected by ipMu; persistence data by fileMu.
// - Operations are O(1); maps are unbounded.
package acl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Minimal, high-performance IP abuse tracker for unauthenticated attempts.
// Blocks an IP for BlockDuration after RateThreshold failures within RateWindow.

// Exported tunables (adjustable from callers/config wiring)
var (
	RateThreshold = 1000
	RateWindow    = 1 * time.Minute
	BlockDuration = 20 * time.Minute
)

// Maximum block time cap in minutes (24 hours)
const maxBlockMinutes = 1440

type ipState struct {
	failureCount int
	successCount int
	blockedUntil time.Time
	windowStart  time.Time
}

var (
	ipMu     sync.RWMutex
	ipStates = make(map[string]*ipState)
	fileMu   sync.Mutex
)

func init() {
	// Start periodic sync to ensure iptables rules match in-memory state
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("🚨 CRITICAL: Panic in IPTables sync recovered! Panic: %v", r)
						log.Printf("Stack trace:\n%s", string(debug.Stack()))
						log.Println("Abuse monitor survived - will retry on next tick")
					}
				}()
				SyncIPTablesWithMemory()
			}()
		}
	}()
}

// In-memory cache to avoid re-reading the JSON file on every block event
// Persisted format (per IP):
//
//	{
//	  "<ip>": { "block_time": "<RFC3339>", "count": <int> }
//	}
type blockedRecord struct {
	BlockTime time.Time `json:"block_time"`
	Count     int       `json:"count"`
	Reason    string    `json:"reason"`
}

var (
	recordsCache       map[string]*blockedRecord
	recordsCacheLoaded bool
	lastFlush          time.Time
)

const flushInterval = 1 * time.Second

// ensureRecordsCacheLoadedLocked loads the records cache from disk if it has
// not yet been loaded. Caller must hold fileMu.
func ensureRecordsCacheLoadedLocked() {
	if recordsCacheLoaded {
		return
	}
	f, err := os.OpenFile(blockListFile, os.O_RDONLY|os.O_CREATE, 0644)
	if err == nil {
		data, _ := io.ReadAll(f)
		_ = f.Close()
		recordsCache = make(map[string]*blockedRecord)
		if len(data) > 0 {
			// Try new object format first: map[string]blockedRecord
			var obj map[string]*blockedRecord
			if err := json.Unmarshal(data, &obj); err == nil {
				for k, v := range obj {
					if v != nil {
						recordsCache[k] = v
					}
				}
			} else {
				// Fallback #1: previous single-object format map[ip]RFC3339-string
				var legacy map[string]string
				if err2 := json.Unmarshal(data, &legacy); err2 == nil {
					for k, v := range legacy {
						tm, _ := time.Parse(time.RFC3339, v)
						recordsCache[k] = &blockedRecord{BlockTime: tm, Count: 1, Reason: "legacy-import"}
					}
				} else {
					// Fallback #2: merge from prior JSON-lines format
					for _, line := range bytes.Split(data, []byte{'\n'}) {
						line = bytes.TrimSpace(line)
						if len(line) == 0 {
							continue
						}
						var rec map[string]string
						if json.Unmarshal(line, &rec) == nil {
							for k, v := range rec {
								tm, _ := time.Parse(time.RFC3339, v)
								recordsCache[k] = &blockedRecord{BlockTime: tm, Count: 1, Reason: "legacy-lines"}
							}
						}
					}
				}
			}
		}
	} else {
		recordsCache = make(map[string]*blockedRecord)
	}
	recordsCacheLoaded = true
}

func ipFromRemoteAddr(remoteAddr string) string {
	// remoteAddr is usually "ip:port"
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return h
	}
	// fallback (unlikely)
	if idx := strings.LastIndex(remoteAddr, ":"); idx != -1 {
		return remoteAddr[:idx]
	}
	return remoteAddr
}

// RegisterUnauthAttemptFromAddr increments the unauth count for the provided
// remote address (as returned by net.Conn.RemoteAddr().String()).
func RegisterUnauthAttemptFromAddr(remoteAddr string) {
	ip := ipFromRemoteAddr(remoteAddr)
	RegisterUnauthAttemptIP(ip)
}

// RegisterUnauthAttemptIP increments the unauth count for an IP and applies
// a temporary block when threshold is reached, provided there were no
// successful requests in the same sliding window.
func RegisterUnauthAttemptIP(ip string) {
	now := time.Now()
	// Fast-path: if already blocked, avoid taking the write lock
	ipMu.RLock()
	if st, ok := ipStates[ip]; ok && st.blockedUntil.After(now) {
		ipMu.RUnlock()
		return
	}
	ipMu.RUnlock()

	ipMu.Lock()
	st, ok := ipStates[ip]
	if !ok {
		st = &ipState{}
		ipStates[ip] = st
	}
	// If currently blocked, do nothing (block persists until expiry).
	if st.blockedUntil.After(now) {
		ipMu.Unlock()
		return
	}
	// If the current window has expired, evaluate the previous window first
	if !st.windowStart.IsZero() && now.Sub(st.windowStart) > RateWindow {
		if st.failureCount >= RateThreshold && st.successCount == 0 {
			prevFails := st.failureCount
			until := computeNextBlockUntil(ip, now)
			st.blockedUntil = until
			st.failureCount = 0
			st.successCount = 0
			st.windowStart = time.Time{}
			ipMu.Unlock()
			setBlockRecord(ip, until, fmt.Sprintf("%d failed within %s without any success", prevFails, RateWindow))
			return
		}
		// Start a fresh window for this failure event
		st.windowStart = now
		st.failureCount = 0
		st.successCount = 0
	}
	// Ensure window is initialized and record this failure
	if st.windowStart.IsZero() {
		st.windowStart = now
	}
	st.failureCount++
	ipMu.Unlock()
}

// RegisterAuthSuccessFromAddr increments success counter for the client's IP.
func RegisterAuthSuccessFromAddr(remoteAddr string) {
	ip := ipFromRemoteAddr(remoteAddr)
	RegisterAuthSuccessIP(ip)
}

// RegisterAuthSuccessIP records a successful authentication event for an IP.
// A success within the current window prevents blocking even with many failures.
func RegisterAuthSuccessIP(ip string) {
	now := time.Now()
	ipMu.Lock()
	st, ok := ipStates[ip]
	if !ok {
		st = &ipState{}
		ipStates[ip] = st
	}
	if st.blockedUntil.After(now) {
		ipMu.Unlock()
		return
	}
	// If the current window has expired, evaluate previous window first
	if !st.windowStart.IsZero() && now.Sub(st.windowStart) > RateWindow {
		if st.failureCount >= RateThreshold && st.successCount == 0 {
			prevFails := st.failureCount
			until := computeNextBlockUntil(ip, now)
			st.blockedUntil = until
			st.failureCount = 0
			st.successCount = 0
			st.windowStart = time.Time{}
			ipMu.Unlock()
			setBlockRecord(ip, until, fmt.Sprintf("%d failed within %s without any success", prevFails, RateWindow))
			return
		}
		// Start a new window for this success event
		st.windowStart = now
		st.failureCount = 0
		st.successCount = 0
	}
	if st.windowStart.IsZero() {
		st.windowStart = now
	}
	st.successCount++
	ipMu.Unlock()
}

// IsIPBlocked returns true when the client IP is within its block period.
func IsIPBlocked(ip string) bool {
	ipMu.RLock()
	st, ok := ipStates[ip]
	if !ok {
		ipMu.RUnlock()
		return false
	}
	blocked := st.blockedUntil.After(time.Now())
	ipMu.RUnlock()
	return blocked
}

const blockListFile = "blocked_ips.txt"

// appendBlockedIPToFile persists the in-memory records cache to disk (throttled).
// File writes are serialized via fileMu to avoid interleaving.
func appendBlockedIPToFile(ip string, until time.Time) {
	fileMu.Lock()
	defer fileMu.Unlock()

	ensureRecordsCacheLoadedLocked()

	// Throttle disk writes under load
	if time.Since(lastFlush) < flushInterval {
		return
	}

	// Rewrite file with a single compact JSON object
	f, err := os.OpenFile(blockListFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	_ = enc.Encode(recordsCache)
	lastFlush = time.Now()
}

// setBlockRecord sets/updates a block record with a reason for the given IP.
func setBlockRecord(ip string, until time.Time, reason string) {
	fileMu.Lock()
	ensureRecordsCacheLoadedLocked()
	if rec, ok := recordsCache[ip]; ok {
		rec.BlockTime = until
		rec.Count++
		rec.Reason = reason
	} else {
		recordsCache[ip] = &blockedRecord{BlockTime: until, Count: 1, Reason: reason}
	}
	fileMu.Unlock()
	appendBlockedIPToFile(ip, until)

	// Add kernel-level rule: early raw/PREROUTING DROP
	if err := AddIPTablesBlock(ip, until); err != nil {
		// Log error but continue - in-memory blocking will still work
		fmt.Printf("Failed to add iptables rule for %s: %v\n", ip, err)
	}
}

// computeNextBlockUntil returns the next block expiry time for the IP based on
// persisted block count, with an increasing schedule and a 24h cap.
// Schedule: 1st=20m, 2nd=30m, 3rd=40m, ... (+10m each), max 1440m.
func computeNextBlockUntil(ip string, now time.Time) time.Time {
	fileMu.Lock()
	ensureRecordsCacheLoadedLocked()
	prev := 0
	if rec, ok := recordsCache[ip]; ok && rec != nil {
		prev = rec.Count
	}
	fileMu.Unlock()

	minutes := 20 + prev*10
	if minutes > maxBlockMinutes {
		minutes = maxBlockMinutes
	}
	return now.Add(time.Duration(minutes) * time.Minute)
}
