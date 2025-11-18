package upstreamselector

import (
	"fmt"
	"log"
	"math/rand"
	"riptide/internal/config"
	"riptide/internal/request"
	"riptide/pkg/dnscache"
	"riptide/pkg/errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ServerCache      *UpstreamProviderCache
	UpstreamDnsCache *dnscache.DNSCache
	UpstreamCache    *sync.Map
	cleanupInterval  = 30 * time.Minute
	cacheExpiration  = 30 * time.Minute
	cacheTTL         = 5 * time.Minute // Reduced from 10min for faster memory recovery
)

type UpstreamProviderCache struct {
	Providers map[string][]*config.UpstreamProvider
	mu        sync.RWMutex
}

type UpstreamCacheEntry struct {
	Proxy        *request.UpstreamProxy
	CreatedTime  time.Time
	ProviderName string
	ExpiresAt    time.Time
}

func init() {
	UpstreamDnsCache = dnscache.NewDNSCache(cacheExpiration, cleanupInterval)
	UpstreamCache = &sync.Map{}
	log.Println("Upstream DNS Cache initialized")
	go startUpstreamCacheJanitor()
}

const upstreamCacheCleanupInterval = 2 * time.Minute // More frequent cleanup for low-memory servers

func startUpstreamCacheJanitor() {
	ticker := time.NewTicker(upstreamCacheCleanupInterval)
	for range ticker.C {
		cleanupUpstreamCache()
	}
}

func cleanupUpstreamCache() {
	now := time.Now()
	totalEntries := 0
	stickyEntries := 0
	deletedEntries := 0
	deletedSticky := 0
	UpstreamCache.Range(func(key, value any) bool {
		totalEntries++
		entry, ok := value.(*UpstreamCacheEntry)
		if !ok {
			UpstreamCache.Delete(key)
			deletedEntries++
			return true
		}
		// Sticky entries have ExpiresAt set; delete when expired
		if !entry.ExpiresAt.IsZero() {
			stickyEntries++
			if now.After(entry.ExpiresAt) {
				UpstreamCache.Delete(key)
				deletedEntries++
				deletedSticky++
			}
			return true
		}
		// Non-sticky entries: honor cacheTTL from CreatedTime
		if now.Sub(entry.CreatedTime) >= cacheTTL {
			UpstreamCache.Delete(key)
			deletedEntries++
		}
		return true
	})
	remaining := totalEntries - deletedEntries
	stickyRemaining := stickyEntries - deletedSticky
	log.Printf("Upstream cache cleanup: total=%d sticky=%d deleted=%d sticky-deleted=%d remaining=%d sticky-remaining=%d", totalEntries, stickyEntries, deletedEntries, deletedSticky, remaining, stickyRemaining)
}

func LoadUpstreamProviders() {
	ServerCache = &UpstreamProviderCache{
		Providers: make(map[string][]*config.UpstreamProvider),
	}
	for i := range config.Cfg.Upstream {
		provider := &config.Cfg.Upstream[i]
		ServerCache.Providers[provider.Package] = append(ServerCache.Providers[provider.Package], provider)
	}
}

func (cache *UpstreamProviderCache) GetRandomProviderByPackage(packageName string) (*config.UpstreamProvider, error) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()

	providers, exists := cache.Providers[packageName]
	if !exists || len(providers) == 0 {
		return nil, errors.ErrNoProviderFound
	}

	totalWeight := 0
	for _, provider := range providers {
		totalWeight += provider.Weight
	}

	randomWeight := rand.Intn(totalWeight) + 1

	for _, provider := range providers {
		randomWeight -= provider.Weight
		if randomWeight <= 0 {
			return provider, nil
		}
	}

	return nil, errors.ErrInvalidUpstreamConfig
}

// GetRandomProviderByPackageAndCountry performs a weighted random pick among providers
// in the given package, filtered by requestedCountry and each provider's AllowedCountries.
// If requestedCountry is empty, no filtering is applied. Providers with empty AllowedCountries
// are eligible for any country.
func (cache *UpstreamProviderCache) GetRandomProviderByPackageAndCountry(packageName, requestedCountry string) (*config.UpstreamProvider, error) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()

	providers, exists := cache.Providers[packageName]
	if !exists || len(providers) == 0 {
		return nil, errors.ErrNoProviderFound
	}

	filtered := providers
	if requestedCountry != "" {
		requestedCountryUpper := strings.ToUpper(requestedCountry)
		tmp := make([]*config.UpstreamProvider, 0, len(providers))
		for _, p := range providers {
			if len(p.AllowedCountries) == 0 {
				tmp = append(tmp, p)
				continue
			}
			allowed := false
			for _, c := range p.AllowedCountries {
				if strings.ToUpper(c) == requestedCountryUpper {
					allowed = true
					break
				}
			}
			if allowed {
				tmp = append(tmp, p)
			}
		}
		filtered = tmp
	}

	if len(filtered) == 0 {
		return nil, errors.ErrNoProviderFound
	}

	totalWeight := 0
	for _, provider := range filtered {
		totalWeight += provider.Weight
	}
	if totalWeight <= 0 {
		return nil, errors.ErrInvalidUpstreamConfig
	}

	randomWeight := rand.Intn(totalWeight) + 1
	for _, provider := range filtered {
		randomWeight -= provider.Weight
		if randomWeight <= 0 {
			return provider, nil
		}
	}
	return nil, errors.ErrInvalidUpstreamConfig
}

func (cache *UpstreamProviderCache) GetProviderByName(name string) (*config.UpstreamProvider, error) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()

	for _, providers := range cache.Providers {
		for _, provider := range providers {
			if provider.Name == name {
				return provider, nil
			}
		}
	}

	return nil, errors.ErrNoProviderFound
}

func ComputeUpstreamProxy(rv *request.Request) error {
	unlockedProviders := []string{"iproyal", "netnut"}
	var provider *config.UpstreamProvider
	var err error

	// Sticky flow when session is set and time parses to a positive duration
	if d, ok := parseTimeToDuration(rv.Credentials.Time); rv.Credentials.Session != "" && ok {
		stickyKey := computeStickyKey(rv)
		if entry, found := UpstreamCache.Load(stickyKey); found {
			cachedEntry := entry.(*UpstreamCacheEntry)
			if time.Now().Before(cachedEntry.ExpiresAt) {
				rv.UpstreamProxy.Name = cachedEntry.ProviderName
				rv.UpstreamProxy.IP = cachedEntry.Proxy.IP
				rv.UpstreamProxy.Port = cachedEntry.Proxy.Port
				rv.UpstreamProxy.Username = cachedEntry.Proxy.Username
				rv.UpstreamProxy.Password = cachedEntry.Proxy.Password
				rv.UpstreamProxy.Socks5 = cachedEntry.Proxy.Socks5
				return nil
			}
			UpstreamCache.Delete(stickyKey)
		}

		// Select provider according to pool rules
		switch rv.Credentials.Pool {
		case "normal":
			provider, err = ServerCache.GetRandomProviderByPackageAndCountry(rv.Credentials.Package, rv.Credentials.Country)
			if err != nil {
				return fmt.Errorf("failed to get provider: %w", err)
			}
		case "unlocked":
			provider, err = ServerCache.GetProviderByName(unlockedProviders[rand.Intn(len(unlockedProviders))])
			if err != nil {
				return fmt.Errorf("failed to get provider: %w", err)
			}
		case "premium":
			provider, err = ServerCache.GetProviderByName("netnut")
			if err != nil {
				return fmt.Errorf("failed to get provider: %w", err)
			}
		default:
			provider, err = ServerCache.GetRandomProviderByPackageAndCountry(rv.Credentials.Package, rv.Credentials.Country)
			if err != nil {
				return fmt.Errorf("failed to get provider: %w", err)
			}
		}

		ip := getRandomIP(provider.IPs)
		if ip == "" {
			return errors.ErrNoIPFound
		}

		upstream := request.UpstreamProxy{}
		err = buildProxy(provider, rv, ip, &upstream)
		if err != nil {
			return fmt.Errorf("failed to build proxy: %w", err)
		}

		rv.UpstreamProxy.Name = provider.Name
		rv.UpstreamProxy.IP = upstream.IP
		rv.UpstreamProxy.Port = upstream.Port
		rv.UpstreamProxy.Username = upstream.Username
		rv.UpstreamProxy.Password = upstream.Password
		rv.UpstreamProxy.Socks5 = upstream.Socks5

		UpstreamCache.Store(stickyKey, &UpstreamCacheEntry{
			Proxy:        &upstream,
			ProviderName: provider.Name,
			CreatedTime:  time.Now(),
			ExpiresAt:    time.Now().Add(d),
		})
		return nil
	}

	// Non-sticky flow: current behavior
	switch rv.Credentials.Pool {
	case "normal":
		provider, err = ServerCache.GetRandomProviderByPackageAndCountry(rv.Credentials.Package, rv.Credentials.Country)
		if err != nil {
			return fmt.Errorf("failed to get provider: %w", err)
		}
	case "unlocked":
		provider, err = ServerCache.GetProviderByName(unlockedProviders[rand.Intn(len(unlockedProviders))])
		if err != nil {
			return fmt.Errorf("failed to get provider: %w", err)
		}
	case "premium":
		provider, err = ServerCache.GetProviderByName("netnut")
		if err != nil {
			return fmt.Errorf("failed to get provider: %w", err)
		}
	default:
		provider, err = ServerCache.GetRandomProviderByPackageAndCountry(rv.Credentials.Package, rv.Credentials.Country)
		if err != nil {
			return fmt.Errorf("failed to get provider: %w", err)
		}
	}

	ip := getRandomIP(provider.IPs)
	if ip == "" {
		return errors.ErrNoIPFound
	}

	cacheKey := computeUpstreamKey(rv, ip)

	if entry, found := UpstreamCache.Load(cacheKey); found {
		cachedEntry := entry.(*UpstreamCacheEntry)
		if time.Since(cachedEntry.CreatedTime) < cacheTTL {
			rv.UpstreamProxy.Name = provider.Name
			rv.UpstreamProxy.IP = cachedEntry.Proxy.IP
			rv.UpstreamProxy.Port = cachedEntry.Proxy.Port
			rv.UpstreamProxy.Username = cachedEntry.Proxy.Username
			rv.UpstreamProxy.Password = cachedEntry.Proxy.Password
			rv.UpstreamProxy.Socks5 = cachedEntry.Proxy.Socks5
			return nil
		}
		UpstreamCache.Delete(cacheKey)
	}

	upstream := request.UpstreamProxy{}
	err = buildProxy(provider, rv, ip, &upstream)
	if err != nil {
		return fmt.Errorf("failed to build proxy: %w", err)
	}
	rv.UpstreamProxy.Name = provider.Name
	rv.UpstreamProxy.IP = upstream.IP
	rv.UpstreamProxy.Port = upstream.Port
	rv.UpstreamProxy.Username = upstream.Username
	rv.UpstreamProxy.Password = upstream.Password
	rv.UpstreamProxy.Socks5 = upstream.Socks5

	UpstreamCache.Store(cacheKey, &UpstreamCacheEntry{
		Proxy:       &upstream,
		CreatedTime: time.Now(),
	})

	return nil
}

func buildProxy(provider *config.UpstreamProvider, rv *request.Request, ip string, r *request.UpstreamProxy) error {
	credentials := map[string]string{
		"user":    rv.Credentials.User,
		"package": rv.Credentials.Package,
		"country": rv.Credentials.Country,
		"session": rv.Credentials.Session,
		"realm":   rv.Credentials.Realm,
		"asn":     rv.Credentials.ASN,
		"isp":     rv.Credentials.ISP,
		"zip":     rv.Credentials.Zip,
		"speed":   rv.Credentials.Speed,
		"time":    rv.Credentials.Time,
		"city":    rv.Credentials.City,
		"state":   rv.Credentials.State,
		"type":    rv.Credentials.Type,
	}

	if provider.Name == "netnut" || provider.Name == "mobile" {
		country := credentials["country"]
		state := credentials["state"]
		city := credentials["city"]
		sessionValue := credentials["session"]
		username := provider.User
		if rv.Credentials.Package == "mobile" {
		} else {
			if country == "" {
				country = "any"
			}
			if country != "" && state != "" && city != "" {
				username = fmt.Sprintf("%s-res_sc-%s_%s_%s", username, country, state, city)
			} else if country != "" && state != "" {
				username = fmt.Sprintf("%s-res_sc-%s_%s", username, country, state)
			} else if country != "" {
				username = fmt.Sprintf("%s-res-%s", username, country)
			}
		}

		if sessionValue != "" {
			username += fmt.Sprintf("-sid-%s", generateNetnutSession())
		}

		// Set the username and password accordingly
		r.Username = username
		r.Password = provider.Password
	} else {
		// Regular build for non-netnut packages
		var format string
		var separator string
		if provider.FormatIn == "password" {
			// If format is in "password", generate the password with placeholders and set only the password
			format = provider.Password
		} else {
			// Otherwise, generate the username with placeholders
			format = provider.User
		}

		separator = provider.Separator
		if separator == "" {
			separator = "-"
		}

		// Populate the format string with the credentials mapping
		for key, placeholder := range provider.Mapping {
			value := credentials[key]
			if value != "" && value != "0" {
				format += separator + placeholder + separator + value
			}
		}

		// Replace any double separators and trim trailing separator
		format = strings.ReplaceAll(format, separator+separator, separator)
		format = strings.TrimSuffix(format, separator)

		// Assign the username or password based on the format mode
		if provider.FormatIn == "password" {
			r.Username = provider.User // Assign a default username if needed
			r.Password = format        // Use the generated format as the password
			//if provider.Name == "iproyal" {
			//	r.Password += "_forcerandom-1"
			//}
		} else {
			r.Username = format            // Use the generated format as the username
			r.Password = provider.Password // Assign the provider's password
		}
	}

	// Resolve the IP address (DNS lookup) and determine if it's a SOCKS5 proxy
	ip, isSocks5 := removeSuffix(ip)
	parts := strings.Split(ip, ":")
	lookup, err := UpstreamDnsCache.Lookup(rv.Ctx, parts[0], false, true)
	if err != nil {
		return fmt.Errorf("%w: %s", errors.ErrDNSLookupFailed, err)
	}

	port, _ := strconv.Atoi(parts[1])
	r.Socks5 = isSocks5
	r.IP = lookup
	r.Port = port

	return nil
}

func getRandomIP(ips []string) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[rand.Intn(len(ips))]
}

func computeUpstreamKey(rv *request.Request, ip string) string {
	var sb strings.Builder
	sb.WriteString(ip)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Package)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Country)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.State)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.City)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.ASN)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Session)
	return sb.String()
}

func removeSuffix(ip string) (string, bool) {
	if strings.HasPrefix(ip, "http://") {
		return ip[7:], false
	}
	if strings.HasPrefix(ip, "socks5://") {
		return ip[9:], true
	}
	return ip, false
}
func generateNetnutSession() string {
	const charset = "0123456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = charset[rand.Intn(len(charset))]
	}
	return string(b)
}

// parseTimeToDuration converts user-provided time strings into a duration.
// Accepts "60", "60s" (seconds) and "60m" (minutes). Returns ok=false if invalid or <= 0.
func parseTimeToDuration(v string) (time.Duration, bool) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return 0, false
	}
	var mult int64 = 1
	var num string
	if strings.HasSuffix(v, "m") {
		mult = 60
		num = strings.TrimSuffix(v, "m")
	} else if strings.HasSuffix(v, "s") {
		mult = 1
		num = strings.TrimSuffix(v, "s")
	} else {
		num = v
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil {
		return 0, false
	}
	secs := n * mult
	if secs <= 0 {
		return 0, false
	}
	// Cap at 180 minutes (10800 seconds)
	const maxStickySeconds int64 = 10800
	if secs > maxStickySeconds {
		secs = maxStickySeconds
	}
	return time.Duration(secs) * time.Second, true
}

// computeStickyKey builds a key that uniquely identifies a client's sticky session intent
// based on identity, package, and session. Time and geo attributes are intentionally excluded
// so that the first successful binding persists until expiry without being overridden by
// subsequent requests with different time or geo values.
func computeStickyKey(rv *request.Request) string {
	var sb strings.Builder
	sb.WriteString("sticky:")
	sb.WriteString(rv.Credentials.User)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Password)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Package)
	sb.WriteString(":")
	sb.WriteString(rv.Credentials.Session)
	return sb.String()
}
