package ipallocator

import (
	"fmt"
	"log"
	"math/rand"
	"net"
	"riptide/internal/config"
	"riptide/internal/rangefinder"
	"sync"
	"time"
)

type Subnet struct {
	ID           int     `json:"id"`
	Range        string  `json:"range"`
	Country      string  `json:"country"`
	City         string  `json:"city"`
	IPv4         bool    `json:"iPv4"`
	Type         *string `json:"type"`
	StartIngoing string  `json:"startIngoing"`
	EndIngoing   string  `json:"endIngoing"`
}

type sessionIPInfo struct {
	ip        net.IP
	timestamp time.Time
	ttl       int
}

var (
	subnets      []net.IPNet
	subnetsMu    sync.RWMutex
	sessionIPMap sync.Map
	randomIPs    []net.IP
	randomIPsMu  sync.RWMutex
	ipLongMap    sync.Map // New map to store ip2long -> net.IP
)

const cleanupInterval = 1 * time.Minute

func init() {
	go cleanupExpiredSessionIPs()
}

func LoadSubnets() {
	subnetsMu.Lock()
	defer subnetsMu.Unlock()
	subnets = []net.IPNet{}
	for _, subnetRange := range config.Cfg.Ipv6 {
		_, ipNet, err := net.ParseCIDR(subnetRange)
		if err == nil {
			subnets = append(subnets, *ipNet)
		}
		log.Println("Loaded subnet:", subnetRange)
	}
	for _, subnet := range config.Cfg.Subnets {
		log.Println("Loading subnet:", subnet)
		ips, err := rangefinder.GenerateIPsInRange(subnet)
		if err != nil {
			fmt.Println("Error:", err)
			return
		}
		for _, ip := range ips {
			AddRandomIP(net.ParseIP(ip))
		}
	}
}

func RandomIPv6(seed ...rand.Rand) net.IP {
	subnetsMu.RLock()
	defer subnetsMu.RUnlock()

	if len(subnets) == 0 {
		return nil
	}

	var chosenSubnet net.IPNet
	if len(seed) > 0 {
		chosenSubnet = subnets[seed[0].Intn(len(subnets))]
	} else {
		chosenSubnet = subnets[rand.Intn(len(subnets))]
	}

	ip := make(net.IP, len(chosenSubnet.IP))
	copy(ip, chosenSubnet.IP)

	for i := len(ip) - 1; i >= 0; i-- {
		if chosenSubnet.Mask[i] == 0xff {
			ip[i] = chosenSubnet.IP[i]
		} else if chosenSubnet.Mask[i] == 0 {
			if len(seed) > 0 {
				ip[i] = byte(seed[0].Intn(256))
			} else {
				ip[i] = byte(rand.Intn(256))
			}
		} else {
			subnetValue := chosenSubnet.IP[i] & chosenSubnet.Mask[i]

			var hostValue byte
			if len(seed) > 0 {
				hostValue = byte(seed[0].Intn(256) & int(^chosenSubnet.Mask[i]))
			} else {
				hostValue = byte(rand.Intn(256) & int(^chosenSubnet.Mask[i]))
			}

			ip[i] = subnetValue | hostValue
		}
	}

	return ip
}

func GetIPv6ForSession(sessionKey string, ttl int) (net.IP, error) {
	now := time.Now()

	if value, exists := sessionIPMap.Load(sessionKey); exists {
		ipInfo := value.(sessionIPInfo)
		if now.Sub(ipInfo.timestamp) < time.Duration(ipInfo.ttl)*time.Second {
			ipInfo.timestamp = now
			sessionIPMap.Store(sessionKey, ipInfo)
			return ipInfo.ip, nil
		}
	}

	ip := RandomIPv6()
	if ip == nil {
		return nil, fmt.Errorf("failed to generate IPv6 address")
	}

	sessionIPMap.Store(sessionKey, sessionIPInfo{
		ip:        ip,
		timestamp: now,
		ttl:       ttl,
	})

	return ip, nil
}

func cleanupExpiredSessionIPs() {
	for {
		time.Sleep(cleanupInterval)
		now := time.Now()

		sessionIPMap.Range(func(key, value interface{}) bool {
			ipInfo := value.(sessionIPInfo)
			if now.Sub(ipInfo.timestamp) >= time.Duration(ipInfo.ttl)*time.Second {
				sessionIPMap.Delete(key)
			}
			return true
		})
	}
}

func RetrieveIP(sessionKey string, ttl int) (net.IP, error) {
	now := time.Now()
	if value, exists := sessionIPMap.Load(sessionKey); exists {
		ipInfo := value.(sessionIPInfo)
		if now.Sub(ipInfo.timestamp) < time.Duration(ipInfo.ttl)*time.Second {
			ipInfo.timestamp = now
			sessionIPMap.Store(sessionKey, ipInfo)
			return ipInfo.ip, nil
		}
	}
	ip := RandomIP()
	if ip == nil {
		return nil, fmt.Errorf("failed to retrieve or generate IP address")
	}

	sessionIPMap.Store(sessionKey, sessionIPInfo{
		ip:        ip,
		timestamp: now,
		ttl:       ttl,
	})

	return ip, nil
}

func AddRandomIP(ip net.IP) {
	randomIPsMu.Lock()
	defer randomIPsMu.Unlock()
	randomIPs = append(randomIPs, ip)

	// Store the ip2long value in the map
	ipLongStr := fmt.Sprintf("%d", ip2long(ip))
	ipLongMap.Store(ipLongStr, ip)
}

func RandomIP() net.IP {
	randomIPsMu.RLock()
	defer randomIPsMu.RUnlock()

	if len(randomIPs) == 0 {
		return nil
	}

	index := rand.Intn(len(randomIPs))
	return randomIPs[index]
}

func ip2long(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 + uint32(ip[1])<<16 + uint32(ip[2])<<8 + uint32(ip[3])
}

func GetIPByLong(ipLongStr string) (net.IP, error) {
	if value, exists := ipLongMap.Load(ipLongStr); exists {
		return value.(net.IP), nil
	}
	return nil, fmt.Errorf("IP not found for ip2long value: %s", ipLongStr)
}
