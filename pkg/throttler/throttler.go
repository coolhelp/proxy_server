package throttler

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Throttler limits per-user bandwidth entirely in memory.
type Throttler struct {
	mu       sync.RWMutex
	limiters map[string]*rate.Limiter
}

// NewThrottler returns an empty throttler instance.
func NewThrottler() *Throttler {
	return &Throttler{limiters: make(map[string]*rate.Limiter)}
}

// GlobalThrottler is the shared throttler used by the application.
var GlobalThrottler *Throttler

// InitThrottler initialises the global throttler. The nodeName parameter is
// kept for API compatibility but is unused in memory-only mode.
func InitThrottler(nodeName string) {
	GlobalThrottler = NewThrottler()
}

// AddUser registers or updates a user's bandwidth limit (in MB/s).
func (t *Throttler) AddUser(key string, limitMBs float64) {
	bytesPerSec := limitMBs * 1024 * 1024 * 0.95
	// Use minimal burst size for extreme high-concurrency scenarios (20K+ connections).
	// Set to buffer size (8KB) to allow one write operation without blocking.
	// This prevents sustained overages when thousands of connections share one limiter.
	burstSize := 8 * 1024 // 8 KB - matches internal buffer size

	t.mu.Lock()
	defer t.mu.Unlock()

	limiter, exists := t.limiters[key]
	if exists {
		newRate := rate.Limit(bytesPerSec)
		if limiter.Limit() != newRate {
			t.limiters[key] = rate.NewLimiter(newRate, burstSize)
		}
	} else {
		t.limiters[key] = rate.NewLimiter(rate.Limit(bytesPerSec), burstSize)
	}
}

// RemoveUser deletes a user's limiter.
func (t *Throttler) RemoveUser(key string) {
	t.mu.Lock()
	delete(t.limiters, key)
	t.mu.Unlock()
}

// Wait blocks until `bytes` tokens are available for the given user.
func (t *Throttler) Wait(ctx context.Context, key string, bytes int) error {
	if ctx == nil {
		panic("throttler: nil context passed to Wait")
	}

	t.mu.RLock()
	limiter, ok := t.limiters[key]
	t.mu.RUnlock()
	if !ok {
		return nil // unlimited
	}
	return limiter.WaitN(ctx, bytes)
}

// Allow reports whether `bytes` tokens are immediately available.
func (t *Throttler) Allow(ctx context.Context, key string, bytes int) bool {
	if ctx == nil {
		panic("throttler: nil context passed to Allow")
	}
	t.mu.RLock()
	limiter, ok := t.limiters[key]
	t.mu.RUnlock()
	if !ok {
		return true // unlimited
	}
	return limiter.AllowN(time.Now(), bytes)
}
