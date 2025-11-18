package usersync

import (
	"log"
	"math"
	"riptide/internal/acl"
	"riptide/internal/acl/keystore"
	"riptide/internal/acl/threadcap"
	"riptide/internal/config"
	"riptide/internal/statistics"
	"riptide/pkg/throttler"
	"runtime/debug"
	"strconv"
	"sync"
	"time"
)

var Stats *statistics.Statistics

// caches to avoid unnecessary resets each sync cycle
// CRITICAL: All three maps are protected by a SINGLE mutex to prevent partial state
// during concurrent key creation (SyncUsers) and deletion (PurgeKey).
// Using separate mutexes would allow PurgeKey to run between cache updates,
// leaving maps in inconsistent state (Issue #2 from developer review).
var (
	cacheMu           sync.Mutex
	currentThroughput = make(map[string]float64) // key -> last throughput MB/s (converted value)
	currentMaxBytes   = make(map[string]int64)   // key -> last remaining quota
	currentMaxThreads = make(map[string]int32)   // key -> last max threads
)

func init() {
	Stats = statistics.GetStatistics()
}

func filterBlacklistedDomains(blacklists []Blacklist, _ []string) []string {
	// Do not subtract whitelisted patterns at sync time; enforce at request time.
	var domains []string
	for _, b := range blacklists {
		if b.Type == "domain" {
			domains = append(domains, b.Value)
		}
	}
	return domains
}

func extractBlacklistedPorts(blacklists []Blacklist) []string {
	var blacklistedPorts []string
	for _, blacklist := range blacklists {
		if blacklist.Type == "port" {
			blacklistedPorts = append(blacklistedPorts, blacklist.Value)
		}
	}
	return blacklistedPorts
}

// BackgroundSync - Production-ready worker goroutine pattern with panic recovery
// This uses a single worker goroutine with a buffered channel and comprehensive error handling
func BackgroundSync() {
	// A channel to trigger the sync. Buffered to prevent blocking if the sync is running.
	syncTrigger := make(chan struct{}, 1)

	// The dedicated worker goroutine - this runs for the lifetime of the application
	// CRITICAL: Panic recovery ensures the worker survives transient failures
	go func() {
		for range syncTrigger {
			// Execute sync in a closure with panic recovery
			func() {
				// Panic recovery is ESSENTIAL for production reliability
				// Without this, a single panic kills the worker permanently
				defer func() {
					if r := recover(); r != nil {
						log.Printf("🚨 CRITICAL: Panic in SyncUsers recovered! Panic: %v", r)
						log.Printf("Stack trace:\n%s", string(debug.Stack()))
						log.Println("Worker goroutine survived - sync will retry on next tick")
					}
				}()

				log.Println("Sync triggered: attempting to sync user details")
				if err := SyncUsers(); err != nil {
					log.Printf("Error syncing user details: %v", err)
				}
			}()
		}
	}()

	// Perform initial sync immediately
	syncTrigger <- struct{}{}

	// Ticker to trigger subsequent syncs
	ticker := time.NewTicker(time.Duration(config.Cfg.Server.UpdateInterval) * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		select {
		case syncTrigger <- struct{}{}:
			// Successfully sent a trigger to the worker
		default:
			// The worker is still busy processing the previous sync, so we skip this tick.
			// This is normal behavior under high load or slow API responses.
			log.Println("SyncUsers is already running, skipping this tick")
		}
	}
}
func SyncUsers() error {
	// Map to track which keys should remain active after sync
	activeKeys := make(map[string]struct{})

	// ⚡ OPTIMIZATION: Pre-allocate whitelist IPs slice with estimated capacity
	// Typical deployment: 50-200 users with 1-5 IPs each = ~100-500 total IPs
	// Pre-allocating avoids multiple reallocations during IP accumulation
	// Impact: Reduces reallocation overhead, improves memory locality
	whitelistIPs := make([]string, 0, 256)

	for _, api := range config.Cfg.API {
		log.Println("Syncing users from API", api.Name)
		blacklists, err := fetchBlacklistsFromAPI(api)
		if err != nil {
			log.Printf("Error fetching blacklists from API %s: %v", api.Name, err)
			continue
		}
		users, err := fetchUsersFromAPI(api)
		if err != nil {
			log.Printf("Error fetching users from API %s: %v", api.Name, err)
			continue
		}

		for _, user := range users {
			for _, plan := range user.Plans {
				key := acl.ComputeKey(user.ProxyUsername, user.ProxyPassword, plan.ProxyTypeID, user.APIName)
				log.Println("Processing key", key)

				if plan.Status != "active" {
					log.Printf("User plan status is %s, skipping key %s", plan.Status, key)
					continue
				}

				// Parse the plan's end date
				endDate, err := parseEndDate(plan.EndDate)
				if err != nil {
					log.Printf("Invalid end_date format for user %s: %v", user.ProxyUsername, err)
					continue
				}

				// Only apply expiration logic if endDate is not nil
				if endDate != nil {
					now := time.Now()
					if !endDate.IsZero() && endDate.Before(now) {
						log.Println("User plan has expired, skipping key", key)
						continue
					}
				}

				// Skip users who have exceeded their bandwidth limit
				if plan.MaxBytes != nil && *plan.BytesUsed >= *plan.MaxBytes {
					log.Println("User has exceeded their bandwidth limit, skipping key", key)
					continue
				}

				// ⚡ OPTIMIZATION: Pre-allocate whitelist slices with estimated capacity
				// Typical plan has 0-10 whitelisted domains/ports
				// Pre-allocating avoids reallocations in the common case
				whitelistedDomains := make([]string, 0, 10)
				whitelistedPorts := make([]string, 0, 10)
				log.Println(plan)
				log.Println(plan.Whitelists)
				for _, whitelist := range plan.Whitelists {
					log.Println("Processing whitelist", whitelist)
					if whitelist.Type == "domain" {
						whitelistedDomains = append(whitelistedDomains, whitelist.Value)
					} else if whitelist.Type == "port" {
						whitelistedPorts = append(whitelistedPorts, whitelist.Value)
					}
				}

				// Extract blacklisted domains and ports
				blacklistedDomains := filterBlacklistedDomains(blacklists, whitelistedDomains)
				blacklistedPorts := extractBlacklistedPorts(blacklists)

				// ⚡ OPTIMIZATION: Pre-allocate IP addresses slice with exact capacity
				// We know the exact size from len(plan.IPAuths), so use it for perfect sizing
				// This eliminates all reallocations for this slice
				ipAddresses := make([]string, 0, len(plan.IPAuths))
				for _, ipAuth := range plan.IPAuths {
					ipAddresses = append(ipAddresses, ipAuth.IPAddress)
				}

				// Add to global whitelist set for kernel fast-path allow
				whitelistIPs = append(whitelistIPs, ipAddresses...)

				log.Println("Whitelisted domains for key", key, "are", whitelistedDomains)
				log.Println("Whitelisted ports for key", key, "are", whitelistedPorts)
				log.Println("Blacklisted domains for key", key, "are", blacklistedDomains)
				log.Println("Blacklisted ports for key", key, "are", blacklistedPorts)

				attributes := keystore.KeyAttributes{
					NeedsThroughputLimit: true,
					NeedsThreadLimit:     true,
					BlacklistedDomains:   blacklistedDomains, // Apply the filtered blacklist
					BlacklistedPorts:     blacklistedPorts,   // Apply the extracted blacklisted ports
					WhitelistedDomains:   whitelistedDomains,
					WhitelistedPorts:     whitelistedPorts,
					IPs:                  ipAddresses, // Use IP auths from plan
					UserID:               strconv.Itoa(user.ID),
					PlanID:               strconv.Itoa(plan.ID),
					ApiName:              user.APIName,
				}

				// ---------------- Calculate all limits ----------------
				var targetThreads int32
				if limited(plan.MaxThreads) {
					targetThreads = int32(*plan.MaxThreads)
				} else {
					// Use the maximum value representable by an int32 to denote "unlimited".
					targetThreads = int32(math.MaxInt32)
				}

				var throttlerValue float64
				if limited(plan.MaxThroughput) {
					throttlerValue = float64(*plan.MaxThroughput) / 8.3
				} else {
					// Represent "unlimited" throughput with the maximum int32 value.
					throttlerValue = float64(math.MaxInt32)
				}

				var targetMaxBytes int64
				if !limited(plan.MaxBytes) {
					// Use the maximum int64 value to denote an unlimited quota.
					targetMaxBytes = int64(math.MaxInt64)
				} else if *plan.BytesUsed < *plan.MaxBytes {
					targetMaxBytes = int64(*plan.MaxBytes - *plan.BytesUsed)
				} else {
					targetMaxBytes = 0
				}

				// CRITICAL: Lock all three cache maps atomically to prevent partial state
				// if PurgeKey() runs concurrently. This ensures all-or-nothing updates.
				cacheMu.Lock()

				// Update thread limit if changed
				prevThr, exists := currentMaxThreads[key]
				if !exists || prevThr != targetThreads {
					threadcap.GlobalPool.CreateCounter(key, targetThreads)
					currentMaxThreads[key] = targetThreads
				}

				// Update throughput if changed
				prevTP, exists := currentThroughput[key]
				if !exists || prevTP != throttlerValue {
					throttler.GlobalThrottler.AddUser(key, throttlerValue)
					currentThroughput[key] = throttlerValue
				}

				// Update bandwidth quota if changed
				prevQuota, exists := currentMaxBytes[key]
				if !exists || prevQuota != targetMaxBytes {
					Stats.SetMaxBytes(key, targetMaxBytes)
					currentMaxBytes[key] = targetMaxBytes
				}

				cacheMu.Unlock()

				// log.Println("Adding key", key, "with attributes", attributes)
				// print each attribute
				// log.Println("NeedsThroughputLimit:", attributes.NeedsThroughputLimit)
				// log.Println("NeedsThreadLimit:", attributes.NeedsThreadLimit)
				// log.Println("BlacklistedDomains:", attributes.BlacklistedDomains)
				// log.Println("WhitelistedPorts:", whitelistedPorts)
				// log.Println("WhitelistedDomains:", whitelistedDomains)
				// log.Println("BlacklistedPorts:", attributes.BlacklistedPorts)
				// log.Println("IPs:", attributes.IPs)
				// log.Println("UserID:", attributes.UserID)
				keystore.KeyStoreInstance.AddKey(key, attributes)

				// Mark the key as active
				activeKeys[key] = struct{}{}
			}
		}
	}

	// Reconcile whitelist ipset with currently active IP auths across all APIs
	acl.SyncWhitelistIPs(whitelistIPs)

	// Remove obsolete keys
	for _, key := range keystore.KeyStoreInstance.GetAllKeys() {
		if _, exists := activeKeys[key]; !exists {
			log.Println("Removing obsolete key", key)
			PurgeKey(key)
		}
	}

	return nil
}

func limited(value *int64) bool {
	return value != nil
}

func parseEndDate(dateStr *string) (*time.Time, error) {
	if dateStr == nil || *dateStr == "" {
		return nil, nil
	}
	parsedDate, err := time.Parse("2006-01-02 15:04:05", *dateStr)
	if err != nil {
		return nil, err
	}
	return &parsedDate, nil
}

// PurgeKey removes all state associated with a user key across subsystems.
func PurgeKey(key string) {
	keystore.KeyStoreInstance.RemoveKey(key)
	threadcap.GlobalPool.RemoveCounter(key)
	throttler.GlobalThrottler.RemoveUser(key)
	Stats.DeleteKey(key)

	// CRITICAL: Purge all three cache maps atomically under single lock
	// to prevent partial state if SyncUsers is concurrently creating the same key
	cacheMu.Lock()
	delete(currentThroughput, key)
	delete(currentMaxBytes, key)
	delete(currentMaxThreads, key)
	cacheMu.Unlock()
}
