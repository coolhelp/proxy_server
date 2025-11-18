package usersync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"riptide/internal/config"
	"strings"
	"sync"
	"time"
)

// Shared HTTP client with connection pooling for efficient reuse
// Critical for high-frequency API calls (1-second intervals)
var (
	httpClientOnce sync.Once
	httpClient     *http.Client
)

func getHTTPClient() *http.Client {
	httpClientOnce.Do(func() {
		httpClient = &http.Client{
			// No timeout set here - we use context timeout for better control
			Transport: &http.Transport{
				MaxIdleConns:        100,              // Pool up to 100 idle connections
				MaxIdleConnsPerHost: 10,               // 10 per API host
				IdleConnTimeout:     90 * time.Second, // Keep connections alive for 90s
				DisableCompression:  false,            // Enable gzip compression
				DisableKeepAlives:   false,            // Enable HTTP keep-alive (critical!)
			},
		}
	})
	return httpClient
}

// makeAPICall performs a GET request to the given endpoint with retry and timeout
// semantics derived from the global configuration.  It marshals the response
// JSON into result.
func makeAPICall(api config.APIConfig, endpoint string, result interface{}) error {
	maxRetries := config.Cfg.Server.Retry.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	timeoutSec := config.Cfg.Server.Retry.Timeout
	if timeoutSec <= 0 {
		timeoutSec = 5
	}
	client := getHTTPClient()

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		// Use closure with defer to ensure context is cancelled after each retry attempt
		// This is critical to prevent goroutine leaks with context.WithTimeout
		err := func() error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
			defer cancel() // Executes at end of THIS function (each retry attempt)

			// Append node scoping if provided via server.node-name and endpoint has no query yet
			baseURL := api.BaseURL + endpoint
			if config.Cfg.Server.NodeName != "" {
				if strings.Contains(baseURL, "?") {
					baseURL = baseURL + "&node=" + url.QueryEscape(config.Cfg.Server.NodeName)
				} else {
					baseURL = baseURL + "?node=" + url.QueryEscape(config.Cfg.Server.NodeName)
				}
			}

			req, err := http.NewRequestWithContext(ctx, "GET", baseURL, nil)
			if err != nil {
				return err // unrecoverable – invalid request
			}
			req.Header.Set("api-key", api.APIKey)

			resp, err := client.Do(req)
			if err != nil {
				return err // transient error, will retry
			}

			// Ensure response body closed before returning
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()

			if readErr != nil {
				return readErr
			}

			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("API %s responded with status: %d", api.Name, resp.StatusCode)
			}

			if err := json.Unmarshal(body, result); err != nil {
				return err // invalid JSON maybe transient
			}

			// Success
			return nil
		}()

		if err == nil {
			return nil // Success
		}

		lastErr = err
		// Sleep before retry (except on last attempt)
		if attempt < maxRetries {
			time.Sleep(time.Duration(timeoutSec) * time.Second)
		}
	}
	return lastErr
}

// Fetch users from the API using the generic makeAPICall function
func fetchUsersFromAPI(api config.APIConfig) ([]User, error) {
	var users []User
	if err := makeAPICall(api, "/riptide", &users); err != nil {
		return nil, err
	}

	// Append the API name to each user
	for i := range users {
		users[i].APIName = api.Name
	}

	return users, nil
}

// Fetch blacklists from the API using the generic makeAPICall function
func fetchBlacklistsFromAPI(api config.APIConfig) ([]Blacklist, error) {
	var blacklists []Blacklist
	if err := makeAPICall(api, "/blacklists", &blacklists); err != nil {
		return nil, err
	}
	return blacklists, nil
}
