package dnscache

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

type entry struct {
	ip        string
	timestamp time.Time
	isIPv6    bool
}

type DNSCache struct {
	cache         map[string]entry
	mu            sync.RWMutex
	expiration    time.Duration
	cleanupTicker *time.Ticker
}

func NewDNSCache(expiration, cleanupInterval time.Duration) *DNSCache {
	d := &DNSCache{
		cache:         make(map[string]entry),
		expiration:    expiration,
		cleanupTicker: time.NewTicker(cleanupInterval),
	}

	go d.updateCache()
	return d
}

func (d *DNSCache) Lookup(ctx context.Context, hostWithPort string, useIPv6, withoutPort bool) (string, error) {
	var host, port string
	var err error

	if withoutPort {
		host = hostWithPort
		port = ""
	} else {
		host, port, err = net.SplitHostPort(hostWithPort)
		if err != nil {
			host = hostWithPort
			port = "80"
		}
	}

	d.mu.RLock()
	e, found := d.cache[host]
	d.mu.RUnlock()

	if found && e.isIPv6 == useIPv6 {
		if withoutPort {
			return e.ip, nil
		}
		return net.JoinHostPort(e.ip, port), nil
	}

	var ips []net.IP
	if useIPv6 {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip6", host)
	} else {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip4", host)
	}

	if err != nil {
		return "", err
	}

	if len(ips) == 0 {
		return "", fmt.Errorf("no %s address found for host %s", func() string {
			if useIPv6 {
				return "IPv6"
			}
			return "IPv4"
		}(), host)
	}

	ip := ips[0].String()
	d.mu.Lock()
	d.cache[host] = entry{ip: ip, timestamp: time.Now(), isIPv6: useIPv6}
	d.mu.Unlock()

	if withoutPort {
		return ip, nil
	}
	return net.JoinHostPort(ip, port), nil
}

func (d *DNSCache) updateCache() {
	// Bound maximum concurrent DNS lookups to avoid spawning an unbounded
	// number of goroutines when many entries expire at once.
	const maxConcurrentLookups = 30

	sem := make(chan struct{}, maxConcurrentLookups)

	for range d.cleanupTicker.C {
		now := time.Now()

		var wg sync.WaitGroup

		d.mu.Lock()
		// Collect the entries that need refreshing into a slice so we can
		// release the lock before performing network I/O.
		var tasks []entry
		for host, e := range d.cache {
			if now.Sub(e.timestamp) > d.expiration {
				tasks = append(tasks, entry{ip: host, isIPv6: e.isIPv6})
			}
		}
		d.mu.Unlock()

		for _, t := range tasks {
			wg.Add(1)
			// Acquire a slot. This blocks when we hit the concurrency limit.
			sem <- struct{}{}

			go func(hostKey string, isIPv6 bool) {
				defer wg.Done()
				defer func() { <-sem }()

				var ips []net.IP
				var err error
				if isIPv6 {
					ips, err = net.DefaultResolver.LookupIP(context.Background(), "ip6", hostKey)
				} else {
					ips, err = net.DefaultResolver.LookupIP(context.Background(), "ip4", hostKey)
				}

				if err == nil && len(ips) > 0 {
					ip := ips[0].String()
					d.mu.Lock()
					d.cache[hostKey] = entry{ip: ip, timestamp: time.Now(), isIPv6: isIPv6}
					d.mu.Unlock()
				} else {
					d.mu.Lock()
					delete(d.cache, hostKey)
					d.mu.Unlock()
				}
			}(t.ip, t.isIPv6)
		}

		wg.Wait()
	}
}

func (d *DNSCache) StopCleanup() {
	d.cleanupTicker.Stop()
}
