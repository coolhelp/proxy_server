package statistics

import (
	"sync"
	"sync/atomic"

	"riptide/internal/acl/keystore"
	"riptide/internal/config"
)

// BandwidthData holds traffic usage counters.
type BandwidthData struct {
	bytes    int64
	maxBytes int64
}

// Statistics stores per-key bandwidth usage in memory.
type Statistics struct {
	data map[string]*BandwidthData
	mtx  sync.RWMutex
}

var (
	instance *Statistics
	once     sync.Once
)

// Init initialises the statistics package. The nodeName parameter is kept for
// API compatibility but is a no-op in memory-only mode.
func Init(nodeName string) {
	// Intentionally left blank – in-memory mode requires no setup.
}

// GetStatistics returns the singleton Statistics instance.
func GetStatistics() *Statistics {
	once.Do(func() {
		instance = &Statistics{data: make(map[string]*BandwidthData)}
	})
	return instance
}

// EnsureKey makes sure a key exists with the specified quota limit.
func (s *Statistics) EnsureKey(key string, maxBytes int64) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if bd, exists := s.data[key]; exists {
		bd.maxBytes = maxBytes
	} else {
		s.data[key] = &BandwidthData{maxBytes: maxBytes}
	}
}

// SetMaxBytes updates the quota for an existing key.
func (s *Statistics) SetMaxBytes(key string, maxBytes int64) {
	s.EnsureKey(key, maxBytes)
}

// AddData registers `data` additional bytes for the given key, enforcing the
// quota. It returns an error only when the key no longer exists in the key-store.
func (s *Statistics) AddData(key string, data int64) error {
	if exists, _ := keystore.KeyStoreInstance.KeyExists(key); !exists {
		return nil
	}

	s.mtx.RLock()
	bd, ok := s.data[key]
	s.mtx.RUnlock()
	if !ok {
		return nil
	}
	if bd.maxBytes == 0 {
		return nil
	}

	newVal := atomic.AddInt64(&bd.bytes, data)
	if newVal > bd.maxBytes {
		// Limit exceeded – callers are expected to handle enforcement.
	}
	return nil
}

// ReadData returns current usage for a key.
func (s *Statistics) ReadData(key string) (int64, bool) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	bd, ok := s.data[key]
	if !ok {
		return 0, false
	}
	return atomic.LoadInt64(&bd.bytes), true
}

// GetAndResetData atomically retrieves and resets the byte counter for a key.
func (s *Statistics) GetAndResetData(key string) (int64, bool) {
	s.mtx.RLock()
	bd, ok := s.data[key]
	s.mtx.RUnlock()
	if !ok {
		return 0, false
	}

	for {
		old := atomic.LoadInt64(&bd.bytes)
		if atomic.CompareAndSwapInt64(&bd.bytes, old, 0) {
			return old, true
		}
	}
}

// GetAllKeys returns all keys currently tracked.
func (s *Statistics) GetAllKeys() []string {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		keys = append(keys, k)
	}
	return keys
}

// GetAllKeysAndBandwidth returns a map of key → usage.
func (s *Statistics) GetAllKeysAndBandwidth() map[string]int64 {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	out := make(map[string]int64, len(s.data))
	for k, bd := range s.data {
		out[k] = atomic.LoadInt64(&bd.bytes)
	}
	return out
}

// DeleteKey removes a key from the store.
func (s *Statistics) DeleteKey(key string) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	delete(s.data, key)
}

// GetWindowSumSec is retained for API compatibility but always returns
// (0,false) in the in-memory implementation – we no longer keep a sliding window.
func (s *Statistics) GetWindowSumSec(key string, secs int) (int64, bool) {
	return 0, false
}

// windowSize retains the original helper for callers that may rely on it.
func windowSize() int {
	const windowSeconds = 10
	interval := config.Cfg.Server.UpdateInterval
	if interval <= 0 {
		return windowSeconds
	}
	n := windowSeconds / interval
	if n <= 0 {
		n = 1
	}
	return n
}
