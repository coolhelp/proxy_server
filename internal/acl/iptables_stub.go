//go:build !linux
// +build !linux

// iptables_stub.go: Stub implementation for non-Linux systems.
// On non-Linux systems, these functions are no-ops since iptables is Linux-specific.
package acl

import (
	"log"
	"time"
)

// SetRiptidePorts is a no-op on non-Linux systems
func SetRiptidePorts(ports []int) {
	// No-op
}

// InitIPTables is a no-op on non-Linux systems
func InitIPTables() error {
	log.Println("IPTables blocking is not available on this platform")
	return nil
}

// AddIPTablesBlock is a no-op on non-Linux systems
func AddIPTablesBlock(ip string, until time.Time) error {
	return nil
}

// RemoveIPTablesBlock is a no-op on non-Linux systems
func RemoveIPTablesBlock(ip string) error {
	return nil
}

// SyncIPTablesWithMemory is a no-op on non-Linux systems
func SyncIPTablesWithMemory() {
	// No-op
}

// SyncWhitelistIPs is a no-op on non-Linux systems
func SyncWhitelistIPs(ips []string) {
	// No-op
}
