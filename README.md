# Riptide Proxy Platform

Riptide is a high‑performance proxy gateway written in Go. It exposes HTTP, HTTPS (CONNECT) and SOCKS5 on the **same port** and applies rich per‑plan limits with efficient in‑memory coordination.

## Feature Matrix

### 1. Protocol & Connectivity
- **Single‑port listener** that automatically multiplexes HTTP, HTTPS (CONNECT) and SOCKS5. A single port range is shared across both protocols for each authentication mode (user/pass and IP-whitelist), simplifying firewall configuration.
- **IPv4 / IPv6 / ISP modes** – automatic handler selection (`local` vs `upstream`).
- Built‑in **DNS cache** to reduce external look‑ups and latency.

### 2. Authentication
- **IP whitelisting** – allow traffic from trusted IP ranges without credentials.
- **Username & Password** – supports HTTP `Proxy‑Authorization` and SOCKS5 RFC‑1929.
- Flexible credential parser that understands tags like `country`, `state`, `city`, `session`, `realm`, `asn`, `speed`, `zip`, `isp` and `time`.

### 3. Access Control Lists (ACL)
- **Keystore** fetched and refreshed from an external API (interval set in `config.json`).
- Per‑key **domain blacklist** and **port whitelist** protection.
- Zero‑copy, in‑memory look‑ups guarded by RW‑mutex for nanosecond access.

### 4. Enforcement Limits (In-Memory)
| Guard | What it limits | Implementation |
|-------|----------------|----------------|
| Thread‑Cap | Max concurrent connections per user | In‑memory atomic counter |
| Speed‑Cap  | Max bytes per second (token bucket) | Go `rate.Limiter` |
| Bandwidth‑Quota | Total bytes per billing cycle | In‑memory tally |

Shared properties:
- **Atomic** operations using sync.Map and atomic counters.
- **High performance** with zero network overhead.
- **Efficient memory usage** with automatic cleanup of inactive users.

### 5. Upstream Selection Engine
- Constructs upstream usernames dynamically from credential tags (country / state / city / realm / session / isp / asn).
- Sticky sessions and geolocation targeting out‑of‑the‑box.
- Routes to remote upstream pools or local ISP / IPv6 pools depending on plan.
- **Source-IP binding** – optional `server.source-ips` array lets you round-robin outbound connections over multiple local addresses.

### 6. Performance Optimizations
- Kernelized TCP with `SO_REUSEPORT` for linear core‑scaling (on Linux).
- Context‑aware read/write deadlines.
- Local **token cache** for efficient rate limiting.
- Sub‑millisecond resolution using monotonic clocks.

## Observability
- Real-time metrics available directly from in-memory data structures.
- Analytics‑ready feeds via **ClickHouse** integration.

### 8. Reliability & Operations
- Safe connection teardown – counters are always decremented, even on panic.
- **Heartbeat** keys and periodic cleanup prevent phantom counters after crashes.
- Unit & integration tests in `test/` directory validate proxy logic.

### 9. Getting Started
```bash
# build
$ go build ./cmd/riptide

# run
$ ./riptide -config config.json
```

Requirements: Go 1.21+, optional ClickHouse 23+ for analytics.

## Summary
Riptide delivers low‑latency Go primitives with in-memory atomic operations to provide enterprise‑grade proxy controls with high performance and reliability.
