//go:build linux
// +build linux

// iptables.go: Linux kernel-level IP blocking using ipset + raw/PREROUTING.
// This module manages an ipset of abusive source IPs and a single raw-table
// PREROUTING rule to silently drop packets pre-conntrack for minimal CPU/RAM.
//
// Rules are tagged with comment "riptide-block" for cleanup on startup.
package acl

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ipset configuration
const (
	ipsetName            = "riptide_block_set"
	ipsetDefaultTTLsec   = 604800 // 7 days default
	whitelistSetName     = "riptide_whitelist_set"
	iptablesAllowComment = "riptide-allow"
	iptablesComment      = "riptide-block"
)

var (
	iptablesMu       sync.Mutex
	blockedIPs       = make(map[string]time.Time) // Track expiry times
	riptidePortRange string                       // Port range that riptide listens on (e.g., "30000:34999")
)

// SetRiptidePorts sets the ports that riptide listens on for port-specific blocking
func SetRiptidePorts(ports []int) {
	iptablesMu.Lock()
	defer iptablesMu.Unlock()

	if len(ports) == 0 {
		riptidePortRange = ""
		return
	}

	// Find min and max ports to create a range
	minPort := ports[0]
	maxPort := ports[0]

	for _, port := range ports {
		if port < minPort {
			minPort = port
		}
		if port > maxPort {
			maxPort = port
		}
	}

	// Use iptables port range syntax
	if minPort == maxPort {
		riptidePortRange = fmt.Sprintf("%d", minPort)
	} else {
		riptidePortRange = fmt.Sprintf("%d:%d", minPort, maxPort)
	}

	log.Printf("Configured iptables blocking for riptide port range: %s", riptidePortRange)

	// Ensure ipsets exist and raw rules installed for this port range
	if err := ensureIPSet(); err != nil {
		log.Printf("Failed to ensure ipset: %v", err)
		return
	}
	if err := ensureWhitelistIPSet(); err != nil {
		log.Printf("Failed to ensure whitelist ipset: %v", err)
		return
	}
	// Ensure DROP is present then place ACCEPT above it
	if err := ensureRawDropRule(); err != nil {
		log.Printf("Failed to ensure raw/PREROUTING rule for ipset: %v", err)
	}
	if err := ensureRawAcceptRule(); err != nil {
		log.Printf("Failed to ensure raw/PREROUTING ACCEPT rule for whitelist: %v", err)
	}
}

// InitIPTables cleans up any existing riptide iptables rules on startup
func InitIPTables() error {
	iptablesMu.Lock()
	defer iptablesMu.Unlock()

	// Clean early raw/PREROUTING rules installed by this process
	iptablesRemoveByComment("raw", "PREROUTING", iptablesComment)

	// Explicitly remove any old whitelist ACCEPT rules by our allow comment
	iptablesRemoveByComment("raw", "PREROUTING", iptablesAllowComment)

	// Ensure ipset exists for kernel-level blocking
	if err := ensureIPSet(); err != nil {
		log.Printf("Failed to setup ipset %s: %v", ipsetName, err)
	}
	// Ensure whitelist ipset exists as well
	if err := ensureWhitelistIPSet(); err != nil {
		log.Printf("Failed to setup whitelist ipset %s: %v", whitelistSetName, err)
	}

	// Start the cleanup goroutine
	go cleanupExpiredRules()

	return nil
}

// AddIPTablesBlock adds iptables rule to drop packets from the given IP on riptide ports
func AddIPTablesBlock(ip string, until time.Time) error {
	iptablesMu.Lock()
	defer iptablesMu.Unlock()

	// Check if already blocked
	if expiry, exists := blockedIPs[ip]; exists && expiry.After(time.Now()) {
		// Update expiry if new block is longer
		if until.After(expiry) {
			blockedIPs[ip] = until
		}
		return nil
	}

	// Ensure ipsets exist and raw rules present
	if err := ensureIPSet(); err != nil {
		return fmt.Errorf("failed to ensure ipset: %w", err)
	}
	_ = ensureWhitelistIPSet()
	if riptidePortRange != "" {
		if err := ensureRawDropRule(); err != nil {
			log.Printf("Failed to ensure raw/PREROUTING rule: %v", err)
		}
		if err := ensureRawAcceptRule(); err != nil {
			log.Printf("Failed to ensure raw/PREROUTING ACCEPT rule: %v", err)
		}
	}

	// If IP is present in whitelist, do not add to blacklist
	if isIPInWhitelist(ip) {
		log.Printf("Skipping blacklist for %s because it is whitelisted", ip)
		return nil
	}

	// TTL seconds (at least 1)
	now := time.Now()
	// Cap TTL to 24h to match userspace policy
	maxTTL := 24 * time.Hour
	if until.Sub(now) > maxTTL {
		until = now.Add(maxTTL)
	}
	ttl := int(until.Sub(now).Seconds())
	if ttl < 1 {
		ttl = 1
	}

	add := exec.Command("ipset", "add", ipsetName, ip, "timeout", fmt.Sprintf("%d", ttl), "-exist")
	if err := add.Run(); err != nil {
		_ = exec.Command("ipset", "del", ipsetName, ip).Run()
		if err2 := exec.Command("ipset", "add", ipsetName, ip, "timeout", fmt.Sprintf("%d", ttl)).Run(); err2 != nil {
			return fmt.Errorf("failed to add %s to ipset %s: %v", ip, ipsetName, err2)
		}
	}

	blockedIPs[ip] = until
	log.Printf("Added %s to ipset %s with ttl=%ds (until %s)", ip, ipsetName, ttl, until.Format(time.RFC3339))
	return nil
}

// RemoveIPTablesBlock removes the iptables rule for the given IP
func RemoveIPTablesBlock(ip string) error {
	iptablesMu.Lock()
	defer iptablesMu.Unlock()

	// Remove from tracking
	delete(blockedIPs, ip)

	// Remove entry from ipset; ignore errors
	_ = exec.Command("ipset", "del", ipsetName, ip).Run()
	log.Printf("Removed %s from ipset %s", ip, ipsetName)
	return nil
}

// cleanupExpiredRules periodically removes expired iptables rules
func cleanupExpiredRules() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now()
		var toRemove []string

		iptablesMu.Lock()
		for ip, expiry := range blockedIPs {
			if now.After(expiry) {
				toRemove = append(toRemove, ip)
			}
		}
		iptablesMu.Unlock()

		// Remove expired entries (ipset auto-expires kernel entries; here we shrink memory)
		for _, ip := range toRemove {
			if err := RemoveIPTablesBlock(ip); err != nil {
				log.Printf("Error removing expired iptables rule for %s: %v", ip, err)
			}
		}
	}
}

// SyncIPTablesWithMemory ensures iptables rules match the in-memory block state
// This is called periodically to handle any discrepancies
func SyncIPTablesWithMemory() {
	ipMu.RLock()
	now := time.Now()
	var activeBlocks []struct {
		ip    string
		until time.Time
	}

	for ip, state := range ipStates {
		if state.blockedUntil.After(now) {
			activeBlocks = append(activeBlocks, struct {
				ip    string
				until time.Time
			}{ip, state.blockedUntil})
		}
	}
	ipMu.RUnlock()

	// Add missing iptables rules
	for _, block := range activeBlocks {
		if err := AddIPTablesBlock(block.ip, block.until); err != nil {
			log.Printf("Error syncing iptables rule for %s: %v", block.ip, err)
		}
	}
}

// ensureIPSet creates the ipset (hash:ip) if it does not already exist.
func ensureIPSet() error {
	create := exec.Command("ipset", "create", ipsetName, "hash:ip", "family", "inet", "timeout", fmt.Sprintf("%d", ipsetDefaultTTLsec), "-exist")
	if err := create.Run(); err == nil {
		return nil
	}
	// Try destroy then recreate to recover from mismatched options/types.
	_ = exec.Command("ipset", "destroy", ipsetName).Run()
	create2 := exec.Command("ipset", "create", ipsetName, "hash:ip", "family", "inet", "timeout", fmt.Sprintf("%d", ipsetDefaultTTLsec))
	if err := create2.Run(); err != nil {
		return fmt.Errorf("ipset create failed: %v", err)
	}
	return nil
}

// ensureRawDropRule ensures a single raw/PREROUTING DROP using the ipset and current port range.
func ensureRawDropRule() error {
	if riptidePortRange == "" {
		return nil
	}
	check := exec.Command("iptables", "-t", "raw", "-C", "PREROUTING",
		"-p", "tcp",
		"-m", "set", "--match-set", ipsetName, "src",
		"--dport", riptidePortRange,
		"-j", "DROP",
		"-m", "comment", "--comment", iptablesComment)
	if err := check.Run(); err == nil {
		return nil
	}
	// Remove any old rules with our comment to prevent duplicates
	iptablesRemoveByComment("raw", "PREROUTING", iptablesComment)
	add := exec.Command("iptables", "-t", "raw", "-I", "PREROUTING", "1",
		"-p", "tcp",
		"-m", "set", "--match-set", ipsetName, "src",
		"--dport", riptidePortRange,
		"-j", "DROP",
		"-m", "comment", "--comment", iptablesComment)
	if err := add.Run(); err != nil {
		return fmt.Errorf("failed to insert raw/PREROUTING DROP for ipset %s on %s: %v", ipsetName, riptidePortRange, err)
	}
	log.Printf("Installed raw/PREROUTING DROP using ipset %s on ports %s", ipsetName, riptidePortRange)
	return nil
}

// iptablesRemoveByComment deletes rules from table/chain that include the given comment.
func iptablesRemoveByComment(table, chain, comment string) {
	cmd := exec.Command("iptables", "-t", table, "-L", chain, "-n", "--line-numbers")
	output, err := cmd.Output()
	if err != nil {
		log.Printf("Failed to list iptables rules for %s/%s: %v", table, chain, err)
		return
	}
	lines := strings.Split(string(output), "\n")
	var rulesToDelete []int
	for _, line := range lines {
		if strings.Contains(line, comment) {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				var lineNum int
				if _, err := fmt.Sscanf(fields[0], "%d", &lineNum); err == nil {
					rulesToDelete = append(rulesToDelete, lineNum)
				}
			}
		}
	}
	for i := len(rulesToDelete) - 1; i >= 0; i-- {
		del := exec.Command("iptables", "-t", table, "-D", chain, fmt.Sprintf("%d", rulesToDelete[i]))
		if err := del.Run(); err != nil {
			log.Printf("Failed to delete iptables rule %d from %s/%s: %v", rulesToDelete[i], table, chain, err)
		}
	}
	if len(rulesToDelete) > 0 {
		log.Printf("Cleaned up %d old riptide iptables rules from %s/%s", len(rulesToDelete), table, chain)
	}
}

// ensureWhitelistIPSet creates the whitelist ipset (hash:ip) with no timeout.
func ensureWhitelistIPSet() error {
	create := exec.Command("ipset", "create", whitelistSetName, "hash:ip", "family", "inet", "-exist")
	if err := create.Run(); err == nil {
		return nil
	}
	_ = exec.Command("ipset", "destroy", whitelistSetName).Run()
	create2 := exec.Command("ipset", "create", whitelistSetName, "hash:ip", "family", "inet")
	if err := create2.Run(); err != nil {
		return fmt.Errorf("whitelist ipset create failed: %v", err)
	}
	return nil
}

// ensureRawAcceptRule ensures a raw/PREROUTING ACCEPT using the whitelist ipset
// and places it at the top of the chain so it precedes the DROP rule.
func ensureRawAcceptRule() error {
	if riptidePortRange == "" {
		return nil
	}
	// Always remove and re-insert at position 1 to guarantee ordering
	iptablesRemoveByComment("raw", "PREROUTING", iptablesAllowComment)
	add := exec.Command("iptables", "-t", "raw", "-I", "PREROUTING", "1",
		"-p", "tcp",
		"-m", "set", "--match-set", whitelistSetName, "src",
		"--dport", riptidePortRange,
		"-j", "ACCEPT",
		"-m", "comment", "--comment", iptablesAllowComment)
	if err := add.Run(); err != nil {
		return fmt.Errorf("failed to insert raw/PREROUTING ACCEPT for ipset %s on %s: %v", whitelistSetName, riptidePortRange, err)
	}
	log.Printf("Installed raw/PREROUTING ACCEPT using ipset %s on ports %s", whitelistSetName, riptidePortRange)
	return nil
}

// isIPInWhitelist checks whether the given IP is a member of the whitelist set.
func isIPInWhitelist(ip string) bool {
	if err := ensureWhitelistIPSet(); err != nil {
		return false
	}
	// ipset test exits with success when member exists
	err := exec.Command("ipset", "test", whitelistSetName, ip).Run()
	return err == nil
}

// listSetMembers returns the current members of the given ipset as a set.
func listSetMembers(setName string) (map[string]struct{}, error) {
	cmd := exec.Command("ipset", "list", setName)
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(output), "\n")
	members := make(map[string]struct{})
	inMembers := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "Members:" {
			inMembers = true
			continue
		}
		if !inMembers || line == "" {
			continue
		}
		// line is expected to be an IP (may include additional fields for timed sets)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := fields[0]
		members[ip] = struct{}{}
	}
	return members, nil
}

// SyncWhitelistIPs reconciles the whitelist ipset with the provided IPv4 IP list.
// It also proactively removes these IPs from the blacklist set if present.
func SyncWhitelistIPs(ips []string) {
	iptablesMu.Lock()
	defer iptablesMu.Unlock()

	if err := ensureWhitelistIPSet(); err != nil {
		log.Printf("Failed to ensure whitelist ipset: %v", err)
		return
	}

	// Build desired membership (IPv4 only here)
	desired := make(map[string]struct{})
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			continue
		}
		desired[ip] = struct{}{}
	}

	// Read current members
	current, err := listSetMembers(whitelistSetName)
	if err != nil {
		log.Printf("Failed to list whitelist ipset members: %v", err)
		current = make(map[string]struct{})
	}

	// Compute removals
	for member := range current {
		if _, keep := desired[member]; !keep {
			_ = exec.Command("ipset", "del", whitelistSetName, member).Run()
		}
	}
	// Compute additions
	for member := range desired {
		if _, exists := current[member]; !exists {
			_ = exec.Command("ipset", "add", whitelistSetName, member, "-exist").Run()
		}
		// Proactively remove from blacklist set if present
		_ = exec.Command("ipset", "del", ipsetName, member).Run()
		// Also clear from local map so cleanup goroutine does not try to remove later
		delete(blockedIPs, member)
	}
}
