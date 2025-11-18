package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	_ "net/http/pprof"
	"riptide/internal/acl"
	"riptide/internal/acl/keystore"
	"riptide/internal/acl/reporter"
	"riptide/internal/acl/threadcap"
	"riptide/internal/acl/usersync"
	"riptide/internal/common"
	"riptide/internal/config"
	"riptide/internal/ipallocator"
	"riptide/internal/logging"
	"riptide/internal/socketmanager"
	"riptide/internal/statistics"
	"riptide/internal/upstreamselector"
	clickhousepkg "riptide/pkg/clickhouse"
	"riptide/pkg/throttler"
	"strconv"
	"strings"
	"time"
)

func init() {
	if err := config.LoadConfig("config.json"); err != nil {
		log.Fatalf("Error loading config: %v", err)
	}

	// Append public IP address to node name
	if ip := getPublicIP(); ip != "" {
		config.Cfg.Server.NodeName = fmt.Sprintf("%s_%s", config.Cfg.Server.NodeName, ip)
	}

	// Enforce non-empty node name so all control-plane requests are node-scoped
	if strings.TrimSpace(config.Cfg.Server.NodeName) == "" {
		log.Fatalf("server.node-name must be set (non-empty). Refusing to start without a node name.")
	}

	// Initialize IPTables blocking (cleans up old rules on startup)
	// This runs early to ensure clean state before any connections
	if err := acl.InitIPTables(); err != nil {
		log.Printf("Warning: Failed to initialize iptables blocking: %v", err)
		// Continue without iptables - in-memory blocking will still work
	}

	statistics.Init(config.Cfg.Server.NodeName)
	threadcap.InitStore(config.Cfg.Server.NodeName)
	logging.InitLogger(config.Cfg.Server.Logging)
	// Prefix standard library logs with node for consistency with zap/file sinks
	log.SetPrefix(fmt.Sprintf("[node=%s] ", config.Cfg.Server.NodeName))
	keystore.InitKeyStore()
	throttler.InitThrottler(config.Cfg.Server.NodeName)
	ipallocator.LoadSubnets()
	go reporter.StartBandwidthReporter()
	// Initialize ClickHouse only when it is enabled in the configuration.
	if clickhousepkg.IsEnabled() {
		_, err := clickhousepkg.InitClickHouse()
		if err != nil {
			log.Fatalf("[CLICKHOUSE] Error initializing ClickHouse: %v", err)
			return
		}
		go clickhousepkg.StartBackgroundInsertion()
	} else {
		log.Println("[CLICKHOUSE] ClickHouse integration disabled – continuing without database logging.")
	}
	upstreamselector.LoadUpstreamProviders()
	if err := usersync.SyncUsers(); err != nil {
		log.Fatalf("Error syncing users: %v", err)
		return
	}
	go usersync.BackgroundSync()
}

// getPublicIP retrieves the external IPv4 address of the current machine.
func getPublicIP() string {
	endpoints := []string{"https://api.ipify.org", "http://ip.bablosoft.com/"}
	client := &http.Client{Timeout: 3 * time.Second}

	for _, url := range endpoints {
		resp, err := client.Get(url)
		if err != nil {
			log.Printf("Failed to obtain public IP from %s: %v", url, err)
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			log.Printf("Failed to read IP response from %s: %v", url, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			log.Printf("Non‑200 response from %s: %d", url, resp.StatusCode)
			continue
		}
		ip := strings.TrimSpace(string(body))
		if ip != "" {
			return ip
		}
	}
	return ""
}

func startPprofServer() {
	log.Println("Starting pprof server on :666")
	if err := http.ListenAndServe("0.0.0.0:666", nil); err != nil {
		log.Fatalf("Failed to start pprof server: %v", err)
	}
}
func startSocketServers() {
	var allPorts []int

	for _, provider := range config.Cfg.API {
		// Start universal SOCKS5 ports (user/pass preferred; fallback to IP allowlist)
		socks5Ports := parsePorts(provider.Ports.UserPass)
		allPorts = append(allPorts, socks5Ports...)

		for _, port := range socks5Ports {
			socketConfig := common.SocketParams{
				Addr:           fmt.Sprintf("0.0.0.0:%d", port),
				Type:           "socks5",
				IpAuth:         false,
				DefaultPackage: provider.DefaultPackage,
				ProviderName:   provider.Name,
			}
			go socketmanager.StartTcpServer(socketConfig)
		}
	}

	// Configure iptables to only block on the specific ports riptide uses
	if len(allPorts) > 0 {
		acl.SetRiptidePorts(allPorts)
	}
}

func parsePorts(port string) []int {
	var ports []int
	if strings.Contains(port, "-") {
		bounds := strings.Split(port, "-")
		start, err := strconv.Atoi(bounds[0])
		if err != nil {
			log.Fatalf("Invalid port start range: %v", err)
		}
		end, err := strconv.Atoi(bounds[1])
		if err != nil {
			log.Fatalf("Invalid port end range: %v", err)
		}
		for i := start; i <= end; i++ {
			ports = append(ports, i)
		}
	} else {
		singlePort, err := strconv.Atoi(port)
		if err != nil {
			log.Fatalf("Invalid port number: %v", err)
		}
		ports = append(ports, singlePort)
	}
	return ports
}

func main() {
	go startPprofServer()
	startSocketServers()
	select {}
}
