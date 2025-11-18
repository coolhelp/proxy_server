# Configuration Documentation

This document provides detailed descriptions for the fields in the `config.json` file.

---

## Root Configuration (`Config`)

The root object contains the main configuration settings for the application.

### Fields
- **`server`**: Defines server-related settings. See [ServerConfig](#serverconfig).
- **`api`**: A list of API configurations. Each entry follows the [APIConfig](#apiconfig) structure.
- **`subnets`**: A list of subnets (IPv4) for internal allocation or access control.
- **`ipv6`**: A list of IPv6 subnets, similar to `subnets`, for environments utilizing IPv6.
- **`upstream`**: A list of upstream providers. Each entry follows the [UpstreamProvider](#upstreamprovider) structure.

- **`clickhouse`** *(optional)*: ClickHouse database settings for long-term analytics. See [ClickhouseConfig](#clickhouseconfig).

---

## ServerConfig

The `server` section contains configurations specific to the server's behavior.

### Fields
- **`logging`**:  
  Specifies the logging level. Common values are:
    - `debug`: Verbose logging, useful for development and troubleshooting.
    - `info`: General runtime information.
    - `error`: Logs only critical errors.  
      Example: `"logging": "debug"`

- **`sni-check`**:  
  Boolean flag to enable or disable Server Name Indication (SNI) checking.
    - `true`: Ensures SNI matches the certificate during connections.
    - `false`: Skips SNI validation.  
      Example: `"sni-check": false`

- **`inflation`**:  
  Defines an optional inflation factor applied when reporting bandwidth usage (percentage).  
  Example: `"inflation": 0`

- **`update-interval`**:  
  Interval in **seconds** between consecutive user-traffic syncs to the control-plane / API.  
  Example: `"update-interval": 30`

- **`retries`**:  
  Configuration for retry behavior. See [RetryConfig](#retryconfig).  
  Example:  
  "retries": {
  "max-retries": 5,
  "timeout": 2
  }


-   **`node-name`**:  
    A unique identifier for the server instance. This is useful for distinguishing logs and traffic.  
    Example: `"node-name": "main-node"`

-   **`source-ips`**:  
    Optional array of local IPv4/IPv6 addresses. When set, Riptide binds every outbound **upstream** connection to the next address in the list (round-robin). Leave empty or omit the field to let the kernel pick the default source IP.  
    Example: `"source-ips": ["192.168.1.1", "192.168.1.2"]`

-   **`ports`**:  
    Universal port range exposed by this API. See [ServerPorts](#serverports).  
    Example:

    ```json
    "ports": {
      "userpass": "8080-8080"
    }
    ```

----------

## RetryConfig

The `retries` section defines how the system handles connection retries.

### Fields

-   **`max-retries`**:  
    Maximum number of retry attempts before considering a connection failed.  
    Example: `"max-retries": 5`

-   **`timeout`**:  
    Time in seconds to wait between retry attempts.  
    Example: `"timeout": 2`


----------

## APIConfig

The `api` section lists APIs and their configurations.

### Fields

-   **`name`**:  
    A unique name for the API configuration, used to reference the API in logs and routing.  
    Example: `"name": "coldproxy"`

-   **`base-url`**:  
    The base URL of the API endpoint. All API requests will be routed through this URL.  
    Example: `"base-url": "https://coldproxy.api.io/api"`

-   **`default-package`**:  
    The default package assigned for this API. For example if you only have 1 package called residential so you dont need to do -package-residential in the user string.
    Example: `"default-package": "residential"`

-   **`api-key`**:  
    The authentication key used to access the API.  
    Example: `"api-key": "1235bfe6-f0ab-41c9-b7f3-084de2b1bf9c"`

-   **`legacy`**:  
    Boolean flag indicating whether the API supports a legacy protocol or format.  There were 2 API's set it to false you dont need the old one.
    Example: `"legacy": false`

-   **`ports`**:  
    Port ranges (see [ServerPorts](#serverports)) that this API instance will listen on.  
    Example:

    ```json
    "ports": {
      "userpass": "8080-8080"
    }
    ```


----------

## ServerPorts

Riptide uses a single, universal listener defined under `userpass`. This listener accepts both authentication modes:

- Username/password via Proxy-Authorization
- Source-IP allowlist (IP auth)

### Fields

-   **`userpass`**:  
    Universal port or port range serving HTTP, HTTPS (CONNECT) and SOCKS5 on the same listener. Works for both username/password and IP-authenticated clients.  
    Example: `"8080-8080"`

Notes:

1. Values accept a single port (e.g. `"8080"`) or an inclusive range (e.g. `"8080-8090"`).
2. HTTP, HTTPS (CONNECT), and SOCKS5 all run on the same `userpass` port(s).


----------

## UpstreamProvider

The `upstream` section defines configurations for upstream proxy providers.

### Fields

-   **`name`**:  
    A unique identifier for the upstream provider.  
    Example: `"name": "residential"`

-   **`ips`**:  
    A list of IP addresses or domains for the upstream provider.  
    Example:

    ```json
    "ips": [
        "http://"
        "socks5://"
    ]
    ```

-   **`user`**:  
    Username for authentication with the upstream provider. Leave empty if not required.  
    Example: `"user": ""`

-   **`password`**:  
    Password for authentication with the upstream provider. Leave empty if not required.  
    Example: `"password": ""`

-   **`weight`**:  
    Weight assigned to the provider, influencing load balancing among multiple upstreams. Higher weights are prioritized.  
    Example: `"weight": 100`

-   **`format-in`**:  
    Defines the expected format for input credentials. Common formats include:

    -   `username`
    -   `email` Example: `"format-in": "username"`
-   **`package`**:  
    The package associated with this upstream, typically defining resource limits or capabilities.  
    Example: `"package": "residential"`

-   **`mapping`**:  
    Defines mappings for attributes such as country, city, and session. See [MappingConfig](#mappingconfig).  
    Example:

    ```json
    "mapping": {
        "country": "country",
        "city": "city",
        "state": "state",
        "session": "session",
        "time": "time"
    }
    
    ```

-   **`separator`**:  
    Specifies the separator character used in the configuration.  
    Example: `"separator": "-"`

-   **`allowed-countries`** *(optional)*:  
    Restricts this upstream to a list of ISO 3166-1 alpha-2 country codes when a client explicitly requests a country via credentials (e.g., `-country-US`).  
    - When the client does not specify a country, this restriction is ignored and the provider remains eligible.  
    - When `allowed-countries` is empty or omitted, the provider is eligible for any country.  
    Example:

    ```json
    "allowed-countries": ["US", "CA"]
    ```

### Example: Weighted load-balancing across upstream providers

When two or more upstream entries share the same `package` value they form a pool.  Riptide will randomly pick **one** entry from that pool for each request and the probability of being selected is proportional to the entry's `weight`:

```
probability(entry) = entry.weight / Σ(all weights in the same package pool)
```

The absolute numbers do **not** have to add up to 100; any ratio works.  In the snippet below requests for the `ipv4residential` package are sent **60 %** of the time to the first provider and **40 %** to the second:

```json5
"upstream": [
  {
    "name": "ipv4residential-primary",
    "ips": [
      "http://1.1.1.1:8080",
      "http://2.2.2.2:8080"
    ],
    "user": "user",
    "password": "pass",
    "weight": 60,
    "format-in": "username",
    "package": "ipv4residential",
    "allowed-countries": ["US"]
  },
  {
    "name": "ipv4residential-backup",
    "ips": [
      "http://3.3.3.3:5050"
    ],
    "user": "user",
    "password": "pass",
    "weight": 40,
    "format-in": "username",
    "package": "ipv4residential"
  }
]
```

A few things to note:

1. The `name` fields do **not** need to be unique, but using distinct identifiers helps when reading logs.
2. Additional providers with the same `package` can be added; just set their `weight` to reflect the traffic share you want.
3. If only a single provider exists in a package pool, its weight has no visible effect (it will always be chosen).

### Country filtering behavior

- If a client requests `-country-US`, only upstreams in the chosen `package` with `"US"` in `allowed-countries` (or with no `allowed-countries`) are eligible.  
- If a client requests `-country-DE`, upstreams restricted to `US` only are excluded; unrestricted ones remain eligible.  
- If no country is requested, all upstreams in the package are eligible irrespective of `allowed-countries`.

----------

## Sticky upstream sessions (username-based)

When clients include both a session and time in the username (per mapping), the system will stick the client to the same upstream IP for the specified time-to-live (TTL).

- **Enablement**: Stickiness activates only when:
  - `session` is non-empty, and
  - `time` parses to a positive duration.

- **Time parsing**:
  - `60` or `60s` → 60 seconds
  - `60m` → 3600 seconds
  - Maximum sticky time is capped at 180 minutes (10800 seconds). Higher values are clamped to this limit.

- **First-time wins**:
  - The first successful request for a given combination establishes the binding and TTL.
  - Subsequent requests with the same session but a different `time` value do not override or extend the binding.
  - Once the original TTL expires, a new request can establish a new binding (subject to the 180-minute cap).

- **Key fields used for stickiness**: `user`, `password`, `package`, `session`.
  - Note: Geo attributes (`country`, `state`, `city`, `zip`, `isp`, `asn`) and `time` are not part of the sticky key.

- **Provider/IP choice**:
  - The chosen upstream provider follows current pool and country filtering rules.
  - A single upstream IP is selected and reused for the duration of the TTL.

- **Fallback**: If either `session` or `time` is missing/invalid, behavior falls back to normal random selection.

----------

## MappingConfig

Mapping fields define how data is mapped between the upstream provider and the system.

### Fields

-   **`country`**:  
    Maps the country attribute for filtering or routing purposes.  
    Example: `"country": "country"`

-   **`city`**:  
    Maps the city attribute.  
    Example: `"city": "city"`

-   **`state`**:  
    Maps the state or region attribute.  
    Example: `"state": "state"`

-   **`session`**:  
    Maps the session attribute to maintain stateful connections.  
    Example: `"session": "session"`

-   **`time`**:  
    Maps time-related attributes (e.g., sticky TTL).  
    Example: `"time": "time"`

----------

## ClickhouseConfig

This section controls the optional ClickHouse integration used for deep analytics.  When disabled the application still runs and all ClickHouse-related functions become no-ops.

### Fields

- **`enabled`** *(boolean, default: inferred)*:  
  • `true` – enable ClickHouse logging.  
  • `false` – disable the database completely.  
  If the flag is omitted, the presence of a non-empty `host` field enables ClickHouse for backward-compatibility.

- **`host`** *(string)*: Host and port of the ClickHouse server, e.g. `"127.0.0.1:9000"`.

- **`username`** *(string)*: Username for ClickHouse authentication (default `default`).

- **`password`** *(string)*: Password for ClickHouse authentication.

Example (enabled):

```json
"clickhouse": {
  "enabled": true,
  "host": "127.0.0.1:9000",
  "username": "default",
  "password": "secret"
}
```

Example (disabled):

```json
"clickhouse": {
  "enabled": false
}
```

If the whole `clickhouse` block is omitted the feature is treated as disabled.

