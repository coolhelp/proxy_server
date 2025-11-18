package keystore

import (
	"hash/fnv"
	"log"
	"regexp"
	"riptide/internal/config"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// KeyAttributes defines the input attributes needed to store a key
type KeyAttributes struct {
	NeedsThroughputLimit bool
	NeedsThreadLimit     bool
	BlacklistedDomains   []string
	BlacklistedPorts     []string // Added WhitelistedPorts as BlacklistedPorts for consistency
	WhitelistedDomains   []string
	WhitelistedPorts     []string
	IPs                  []string
	Key                  string
	UserID               string
	PlanID               string
	ApiName              string
}

// KeyInfo defines the information stored for each key in the KeyStore
type KeyInfo struct {
	LastAccessTime       time.Time
	NeedsThroughputLimit bool
	NeedsThreadLimit     bool
	Key                  string
	BlacklistedDomains   map[string]bool
	BlacklistedPorts     map[string]bool // map of ports that are blacklisted
	WhitelistedPorts     map[string]bool // map of ports that are explicitly allowed
	// Compiled regex caches for domain patterns
	BlacklistedDomainPatterns []*regexp.Regexp
	WhitelistedDomainPatterns []*regexp.Regexp
	IPs                       map[string]bool
	UserID                    string
	PlanID                    string
	apiName                   string
}

// KeyShard represents a partition of the key store with its own mutex and key map
type KeyShard struct {
	mu   sync.RWMutex
	keys map[string]KeyInfo
}

// KeyStore is the main structure holding multiple KeyShards for concurrent access
type KeyStore struct {
	shards []*KeyShard
	// Fast IP -> key index to avoid O(N) scans on unauthenticated IP lookups
	ipIndex map[string]string
	ipIdxMu sync.RWMutex
}

var KeyStoreInstance *KeyStore

const numShards = 32

func InitKeyStore() {
	KeyStoreInstance = NewKeyStore()
	//go KeyStoreInstance.StartCleanupRoutine(time.Duration(config.Cfg.Server.UpdateInterval) * time.Second)
}

// NewKeyStore initializes the KeyStore with a fixed number of shards
func NewKeyStore() *KeyStore {
	ks := &KeyStore{
		shards:  make([]*KeyShard, numShards),
		ipIndex: make(map[string]string),
	}
	for i := 0; i < numShards; i++ {
		ks.shards[i] = &KeyShard{keys: make(map[string]KeyInfo)}
	}
	return ks
}

// getShard returns the shard corresponding to a given key
func (ks *KeyStore) getShard(key string) *KeyShard {
	hash := fnv.New32a()
	hash.Write([]byte(key))
	return ks.shards[hash.Sum32()%numShards]
}

// AddKey stores a key in the key store along with its attributes and an APIID
func (ks *KeyStore) AddKey(key string, attributes KeyAttributes) {
	shard := ks.getShard(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	// Convert the slices into maps for more efficient lookups
	domainMap := make(map[string]bool)
	portMap := make(map[string]bool)
	whitelistPortMap := make(map[string]bool)
	ipMap := make(map[string]bool)
	// Compile regexes for domain patterns once per key for performance
	blacklistCompiled := make([]*regexp.Regexp, 0, len(attributes.BlacklistedDomains))
	whitelistCompiled := make([]*regexp.Regexp, 0, len(attributes.WhitelistedDomains))
	for _, domain := range attributes.BlacklistedDomains {
		domainMap[domain] = true
		if re := compileWildcard(domain); re != nil {
			blacklistCompiled = append(blacklistCompiled, re)
		}
	}
	for _, domain := range attributes.WhitelistedDomains {
		if re := compileWildcard(domain); re != nil {
			whitelistCompiled = append(whitelistCompiled, re)
		}
	}
	for _, port := range attributes.BlacklistedPorts {
		portMap[port] = true
	}
	for _, port := range attributes.WhitelistedPorts {
		whitelistPortMap[port] = true
	}
	for _, ip := range attributes.IPs {
		ipMap[ip] = true
	}

	// Remove old IP index entries for this key to avoid stale mappings
	if oldInfo, exists := shard.keys[key]; exists {
		if len(oldInfo.IPs) > 0 {
			ks.ipIdxMu.Lock()
			for ip := range oldInfo.IPs {
				if mappedKey, ok := ks.ipIndex[ip]; ok && mappedKey == key {
					delete(ks.ipIndex, ip)
				}
			}
			ks.ipIdxMu.Unlock()
		}
	}

	shard.keys[key] = KeyInfo{
		LastAccessTime:            time.Now(),
		NeedsThroughputLimit:      attributes.NeedsThroughputLimit,
		NeedsThreadLimit:          attributes.NeedsThreadLimit,
		BlacklistedDomains:        domainMap,
		BlacklistedPorts:          portMap,
		WhitelistedPorts:          whitelistPortMap,
		BlacklistedDomainPatterns: blacklistCompiled,
		WhitelistedDomainPatterns: whitelistCompiled,
		IPs:                       ipMap,
		UserID:                    attributes.UserID,
		PlanID:                    attributes.PlanID,
		apiName:                   attributes.ApiName,
		Key:                       key,
	}

	// Update IP index with new allowlist
	if len(attributes.IPs) > 0 {
		ks.ipIdxMu.Lock()
		for _, ip := range attributes.IPs {
			ks.ipIndex[ip] = key
		}
		ks.ipIdxMu.Unlock()
	}
}

func (ks *KeyStore) GetKeyByIP(ip string) (*KeyInfo, bool) {
	// Fast path: check index first
	ks.ipIdxMu.RLock()
	key, ok := ks.ipIndex[ip]
	ks.ipIdxMu.RUnlock()
	if ok {
		exists, info := ks.KeyExists(key)
		if exists {
			return info, true
		}
		// fall through if index is stale
	}

	// Slow path: scan shards for legacy safety
	for _, shard := range ks.shards {
		shard.mu.RLock()
		for _, info := range shard.keys {
			if info.IPs[ip] {
				shard.mu.RUnlock()
				return &info, true
			}
		}
		shard.mu.RUnlock()
	}
	return nil, false
}

// RemoveKey removes a key from the store
func (ks *KeyStore) RemoveKey(key string) {
	shard := ks.getShard(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if info, exists := shard.keys[key]; exists {
		if len(info.IPs) > 0 {
			ks.ipIdxMu.Lock()
			for ip := range info.IPs {
				if mappedKey, ok := ks.ipIndex[ip]; ok && mappedKey == key {
					delete(ks.ipIndex, ip)
				}
			}
			ks.ipIdxMu.Unlock()
		}
	}
	delete(shard.keys, key)
}

// StartCleanupRoutine runs a cleanup routine at specified intervals
func (ks *KeyStore) StartCleanupRoutine(interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("🚨 CRITICAL: Panic in KeyStore cleanup recovered! Panic: %v", r)
						log.Printf("Stack trace:\n%s", string(debug.Stack()))
						log.Println("KeyStore cleanup survived - will retry on next tick")
					}
				}()
				ks.cleanupExpiredKeys()
			}()
		}
	}()
}

// cleanupExpiredKeys removes keys that have not been accessed for a certain duration
func (ks *KeyStore) cleanupExpiredKeys() {
	for _, shard := range ks.shards {
		shard.mu.Lock()
		currentTime := time.Now()
		for key, info := range shard.keys {
			if currentTime.Sub(info.LastAccessTime) > time.Duration(config.Cfg.Server.UpdateInterval)*time.Second*99999 {
				// purge IP index entries for this key
				if len(info.IPs) > 0 {
					ks.ipIdxMu.Lock()
					for ip := range info.IPs {
						if mappedKey, ok := ks.ipIndex[ip]; ok && mappedKey == key {
							delete(ks.ipIndex, ip)
						}
					}
					ks.ipIdxMu.Unlock()
				}
				delete(shard.keys, key)
			}
		}
		shard.mu.Unlock()
	}
}

func (ks *KeyStore) CheckBlacklistedDomain(key, domain string) bool {
	firstColon := strings.IndexByte(domain, ':')
	if firstColon != -1 {
		domain = domain[:firstColon]
	}
	shard := ks.getShard(key)
	shard.mu.RLock()
	defer shard.mu.RUnlock()
	if info, exists := shard.keys[key]; exists {
		// Whitelist takes precedence
		for _, re := range info.WhitelistedDomainPatterns {
			if re.MatchString(domain) {
				return false
			}
		}
		// Then check blacklist patterns
		for _, re := range info.BlacklistedDomainPatterns {
			if re.MatchString(domain) {
				return true
			}
		}
		// Fallback to legacy wildcard matching if caches are empty
		if len(info.BlacklistedDomainPatterns) == 0 && len(info.WhitelistedDomainPatterns) == 0 {
			for blocked := range info.BlacklistedDomains {
				if wildcardMatch(blocked, domain) {
					return true
				}
			}
		}
	}
	return false
}

func wildcardMatch(pattern, str string) bool {
	p := strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`)
	matched, _ := regexp.MatchString("^"+p+"$", str)
	return matched
}

// compileWildcard compiles a shell-style wildcard (supports * only) into an anchored regexp.
func compileWildcard(pattern string) *regexp.Regexp {
	p := strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`)
	re, err := regexp.Compile("^" + p + "$")
	if err != nil {
		log.Printf("invalid domain pattern '%s': %v", pattern, err)
		return nil
	}
	return re
}

// CheckWhitelistedPort checks if a port is whitelisted for a given key
func (ks *KeyStore) CheckWhitelistedPort(key, port string) bool {
	shard := ks.getShard(key)
	shard.mu.RLock()
	defer shard.mu.RUnlock()
	if info, exists := shard.keys[key]; exists {
		// Whitelist overrides blacklist
		if info.WhitelistedPorts[port] {
			return false
		}
		if info.BlacklistedPorts[port] {
			return true
		}
		return false
	}
	return false
}

func (ks *KeyStore) KeyExists(key string) (bool, *KeyInfo) {
	shard := ks.getShard(key)
	shard.mu.RLock()
	defer shard.mu.RUnlock()

	info, exists := shard.keys[key]
	if exists {
		return true, &info
	}
	return false, nil
}

// GetAllKeys returns a slice containing all keys currently stored in the KeyStore.
func (ks *KeyStore) GetAllKeys() []string {
	var all []string
	for _, shard := range ks.shards {
		shard.mu.RLock()
		for k := range shard.keys {
			all = append(all, k)
		}
		shard.mu.RUnlock()
	}
	return all
}
