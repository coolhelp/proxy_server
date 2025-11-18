package threadcap

import "sync"

// ConcurrencyCounter tracks concurrent operations for a key.
type ConcurrencyCounter struct {
	mu           sync.Mutex
	CurrentCount int32
	MaxCount     int32
}

// Increment increases the counter if below MaxCount.
func (c *ConcurrencyCounter) Increment() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.CurrentCount >= c.MaxCount {
		return false
	}
	c.CurrentCount++
	return true
}

// Decrement decreases the counter.
func (c *ConcurrencyCounter) Decrement() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.CurrentCount <= 0 {
		return false
	}
	c.CurrentCount--
	return true
}

// Pool manages a set of concurrency counters.
type Pool struct {
	counters sync.Map // map[string]*ConcurrencyCounter
}

// GlobalPool is the package-level shared pool instance.
var GlobalPool = &Pool{}

// InitStore is kept for backwards compatibility but is a no-op in memory mode.
func InitStore(nodeName string) {}

// CreateCounter creates a new counter or updates an existing one.
func (p *Pool) CreateCounter(key string, maxCount int32) *ConcurrencyCounter {
	counter := &ConcurrencyCounter{MaxCount: maxCount}
	actual, loaded := p.counters.LoadOrStore(key, counter)
	if loaded {
		existing := actual.(*ConcurrencyCounter)
		existing.mu.Lock()
		existing.MaxCount = maxCount
		existing.mu.Unlock()
		return nil
	}
	return counter
}

// GetCounter retrieves the counter for a key.
func (p *Pool) GetCounter(key string) *ConcurrencyCounter {
	val, ok := p.counters.Load(key)
	if !ok {
		return nil
	}
	return val.(*ConcurrencyCounter)
}

// GetRunningThreadCount returns the current count of running threads for a key.
func (p *Pool) GetRunningThreadCount(key string) (int, error) {
	c := p.GetCounter(key)
	if c == nil {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return int(c.CurrentCount), nil
}

// RemoveCounter deletes a counter from the pool.
func (p *Pool) RemoveCounter(key string) {
	p.counters.Delete(key)
}
