package iputil

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
)

var (
	proxyMu        sync.RWMutex
	trustedProxies = defaultTrustedProxies()
)

func defaultTrustedProxies() []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range []string{"127.0.0.0/8", "::1/128"} {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			nets = append(nets, ipNet)
		}
	}
	return nets
}

// ResetDefaultTrustedProxies restores the default loopback trusted proxies (127.0.0.0/8, ::1/128).
func ResetDefaultTrustedProxies() {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	trustedProxies = defaultTrustedProxies()
}

// SetTrustedProxies configures the list of trusted proxy IPs or CIDRs.
// Passing an empty slice disables trusting any proxy headers.
func SetTrustedProxies(entries []string) error {
	var nets []*net.IPNet
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return fmt.Errorf("invalid trusted proxy CIDR %q: %w", entry, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return fmt.Errorf("invalid trusted proxy IP %q", entry)
		}
		if ip4 := ip.To4(); ip4 != nil {
			nets = append(nets, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}

	proxyMu.Lock()
	trustedProxies = nets
	proxyMu.Unlock()
	return nil
}

func isTrustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	proxyMu.RLock()
	defer proxyMu.RUnlock()
	for _, ipNet := range trustedProxies {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return net.ParseIP(strings.TrimSpace(remoteAddr))
	}
	return net.ParseIP(strings.TrimSpace(host))
}

// GetClientIP determines the client's IP address safely.
// Proxy headers (X-Forwarded-For, X-Real-IP) are only consulted when the direct
// peer (r.RemoteAddr) is a configured trusted proxy. When X-Forwarded-For is
// inspected, it is traversed from right to left and returns the rightmost
// untrusted IP address to prevent client-side X-Forwarded-For spoofing.
func GetClientIP(r *http.Request) string {
	remoteIP := parseRemoteIP(r.RemoteAddr)
	if remoteIP == nil {
		return ""
	}

	if !isTrustedProxy(remoteIP) {
		return remoteIP.String()
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		var leftmostTrusted net.IP
		for _, rawPart := range slices.Backward(parts) {
			candidate := net.ParseIP(strings.TrimSpace(rawPart))
			if candidate == nil {
				// Stop trusting further left if a proxy/client injected garbage.
				break
			}
			if !isTrustedProxy(candidate) {
				return candidate.String()
			}
			leftmostTrusted = candidate
		}
		if leftmostTrusted != nil {
			return leftmostTrusted.String()
		}
	}

	if xRealIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); xRealIP != "" {
		if ip := net.ParseIP(xRealIP); ip != nil {
			return ip.String()
		}
	}

	return remoteIP.String()
}
