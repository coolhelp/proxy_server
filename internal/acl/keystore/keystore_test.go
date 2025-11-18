package keystore

import "testing"

func TestDomainWhitelistOverridesBlacklistPattern(t *testing.T) {
	InitKeyStore()

	key := "user:pass:package:api"
	attrs := KeyAttributes{
		BlacklistedDomains: []string{"*.paypal.com"},
		WhitelistedDomains: []string{"api.paypal.com"},
	}
	KeyStoreInstance.AddKey(key, attrs)

	if blocked := KeyStoreInstance.CheckBlacklistedDomain(key, "api.paypal.com:443"); blocked {
		t.Fatalf("expected api.paypal.com to be allowed due to whitelist override, but was blocked")
	}
	if blocked := KeyStoreInstance.CheckBlacklistedDomain(key, "www.paypal.com"); !blocked {
		t.Fatalf("expected www.paypal.com to be blocked by blacklist pattern, but was allowed")
	}
}

func TestPortWhitelistOverridesBlacklist(t *testing.T) {
	InitKeyStore()

	key := "user:pass:package:api:ports"
	attrs := KeyAttributes{
		BlacklistedPorts: []string{"443"},
		WhitelistedPorts: []string{"443"},
	}
	KeyStoreInstance.AddKey(key, attrs)

	if blacklisted := KeyStoreInstance.CheckWhitelistedPort(key, "443"); blacklisted {
		t.Fatalf("expected port 443 to be allowed due to whitelist override, but was blacklisted")
	}

	// Ensure a different blacklisted port without whitelist is blocked
	key2 := "user:pass:package:api:ports2"
	attrs2 := KeyAttributes{BlacklistedPorts: []string{"8080"}}
	KeyStoreInstance.AddKey(key2, attrs2)
	if blacklisted := KeyStoreInstance.CheckWhitelistedPort(key2, "8080"); !blacklisted {
		t.Fatalf("expected port 8080 to be blacklisted, but was allowed")
	}
}

func TestGetKeyByIPIndexLookup(t *testing.T) {
	InitKeyStore()

	key1 := "pkg:alice:pass:api"
	key2 := "pkg:bob:pass:api"

	KeyStoreInstance.AddKey(key1, KeyAttributes{IPs: []string{"1.2.3.4"}})
	KeyStoreInstance.AddKey(key2, KeyAttributes{IPs: []string{"5.6.7.8"}})

	if info, ok := KeyStoreInstance.GetKeyByIP("1.2.3.4"); !ok || info.Key != key1 {
		t.Fatalf("expected key for 1.2.3.4 to be %s, got ok=%v key=%v", key1, ok, func() string {
			if info != nil {
				return info.Key
			}
			return ""
		}())
	}

	if info, ok := KeyStoreInstance.GetKeyByIP("5.6.7.8"); !ok || info.Key != key2 {
		t.Fatalf("expected key for 5.6.7.8 to be %s, got ok=%v key=%v", key2, ok, func() string {
			if info != nil {
				return info.Key
			}
			return ""
		}())
	}
}

func TestGetKeyByIPAfterRemove(t *testing.T) {
	InitKeyStore()

	key := "pkg:charlie:pass:api"
	KeyStoreInstance.AddKey(key, KeyAttributes{IPs: []string{"9.9.9.9"}})

	if info, ok := KeyStoreInstance.GetKeyByIP("9.9.9.9"); !ok || info.Key != key {
		t.Fatalf("expected key for 9.9.9.9 to be %s before removal", key)
	}

	KeyStoreInstance.RemoveKey(key)

	if _, ok := KeyStoreInstance.GetKeyByIP("9.9.9.9"); ok {
		t.Fatalf("expected no key for 9.9.9.9 after removal")
	}
}
