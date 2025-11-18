package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"golang.org/x/net/proxy"
)

const (
	ipInfoURL     = "http://ipinfo.io"
	httpProxy     = "http://127.0.0.1:40000"
	socks5Proxy   = "socks5://127.0.0.1:50000"
	proxyUsername = "WzSyuIhK"
	proxyPassword = "7vvFVTJu"
)

type IPInfoResponse struct {
	IP       string `json:"ip"`
	City     string `json:"city"`
	Region   string `json:"region"`
	Country  string `json:"country"`
	Loc      string `json:"loc"`
	Org      string `json:"org"`
	Postal   string `json:"postal"`
	Timezone string `json:"timezone"`
	Readme   string `json:"readme"`
}

func TestHTTPProxyHTTPS(t *testing.T) {
	proxyURL := fmt.Sprintf("http://%s:%s@%s", proxyUsername, proxyPassword, httpProxy)
	tr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse(proxyURL)
		},
	}
	client := &http.Client{Transport: tr}

	resp, err := client.Get(ipInfoURL)
	if err != nil {
		t.Fatalf("Error making request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status code 200, got %d", resp.StatusCode)
	}

	var ipInfo IPInfoResponse
	err = json.NewDecoder(resp.Body).Decode(&ipInfo)
	if err != nil {
		t.Fatalf("Error decoding response: %v", err)
	}

	fmt.Printf("IP Info: %+v\n", ipInfo)
}

func TestHTTPProxyHTTP(t *testing.T) {
	proxyURL := fmt.Sprintf("http://%s:%s@%s", proxyUsername, proxyPassword, httpProxy)
	tr := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse(proxyURL)
		},
	}
	client := &http.Client{Transport: tr}

	resp, err := client.Get("http://" + ipInfoURL[8:])
	if err != nil {
		t.Fatalf("Error making request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status code 200, got %d", resp.StatusCode)
	}

	var ipInfo IPInfoResponse
	err = json.NewDecoder(resp.Body).Decode(&ipInfo)
	if err != nil {
		t.Fatalf("Error decoding response: %v", err)
	}

	fmt.Printf("IP Info: %+v\n", ipInfo)
}

func TestSOCKS5ProxyHTTP(t *testing.T) {
	dialer, err := proxy.SOCKS5("tcp", socks5Proxy,
		&proxy.Auth{User: proxyUsername, Password: proxyPassword},
		proxy.Direct)
	if err != nil {
		t.Fatalf("Error creating SOCKS5 dialer: %v", err)
	}
	tr := &http.Transport{Dial: dialer.Dial}
	client := &http.Client{Transport: tr}

	resp, err := client.Get("http://" + ipInfoURL[8:])
	if err != nil {
		t.Fatalf("Error making request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status code 200, got %d", resp.StatusCode)
	}

	var ipInfo IPInfoResponse
	err = json.NewDecoder(resp.Body).Decode(&ipInfo)
	if err != nil {
		t.Fatalf("Error decoding response: %v", err)
	}

	fmt.Printf("IP Info: %+v\n", ipInfo)
}

func TestSOCKS5ProxyHTTPS(t *testing.T) {
	dialer, err := proxy.SOCKS5("tcp", socks5Proxy,
		&proxy.Auth{User: proxyUsername, Password: proxyPassword},
		proxy.Direct)
	if err != nil {
		t.Fatalf("Error creating SOCKS5 dialer: %v", err)
	}
	tr := &http.Transport{Dial: dialer.Dial}
	client := &http.Client{Transport: tr}

	resp, err := client.Get(ipInfoURL)
	if err != nil {
		t.Fatalf("Error making request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status code 200, got %d", resp.StatusCode)
	}

	var ipInfo IPInfoResponse
	err = json.NewDecoder(resp.Body).Decode(&ipInfo)
	if err != nil {
		t.Fatalf("Error decoding response: %v", err)
	}

	fmt.Printf("IP Info: %+v\n", ipInfo)
}
