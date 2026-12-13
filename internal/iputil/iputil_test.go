package iputil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetClientIP(t *testing.T) {
	t.Cleanup(ResetDefaultTrustedProxies)

	tests := []struct {
		name           string
		trustedProxies []string // nil means keep default loopback
		headers        map[string]string
		remoteAddr     string
		want           string
	}{
		{
			name: "Untrusted peer ignores spoofed X-Forwarded-For and X-Real-IP",
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.1, 198.51.100.2",
				"X-Real-IP":       "203.0.113.99",
			},
			remoteAddr: "198.51.100.5:12345",
			want:       "198.51.100.5",
		},
		{
			name: "Loopback trusted proxy extracts rightmost untrusted IP (defeats XFF spoofing)",
			headers: map[string]string{
				"X-Forwarded-For": "1.2.3.4, 203.0.113.1",
			},
			remoteAddr: "127.0.0.1:45678",
			want:       "203.0.113.1",
		},
		{
			name:           "Multi-hop trusted proxies return rightmost untrusted IP",
			trustedProxies: []string{"127.0.0.0/8", "10.0.0.0/8"},
			headers: map[string]string{
				"X-Forwarded-For": "198.51.100.99, 203.0.113.7, 10.0.0.4",
			},
			remoteAddr: "127.0.0.1:12345",
			want:       "203.0.113.7",
		},
		{
			name: "Trusted proxy with invalid X-Forwarded-For falls back to X-Real-IP",
			headers: map[string]string{
				"X-Forwarded-For": "badip",
				"X-Real-IP":       "198.51.100.3",
			},
			remoteAddr: "127.0.0.1:12345",
			want:       "198.51.100.3",
		},
		{
			name: "Trusted proxy with X-Real-IP only",
			headers: map[string]string{
				"X-Real-IP": "198.51.100.4",
			},
			remoteAddr: "[::1]:12345",
			want:       "198.51.100.4",
		},
		{
			name:       "RemoteAddr with port and no headers",
			headers:    nil,
			remoteAddr: "198.51.100.5:5678",
			want:       "198.51.100.5",
		},
		{
			name:       "RemoteAddr without port",
			headers:    nil,
			remoteAddr: "198.51.100.6",
			want:       "198.51.100.6",
		},
		{
			name: "Invalid RemoteAddr returns empty even if headers present",
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.1",
				"X-Real-IP":       "203.0.113.2",
			},
			remoteAddr: "not-an-ip",
			want:       "",
		},
		{
			name:           "IPv6 trusted proxy with IPv6 client in X-Forwarded-For",
			trustedProxies: []string{"2001:db8:ffff::/48"},
			headers: map[string]string{
				"X-Forwarded-For": "2001:db8::1",
			},
			remoteAddr: "[2001:db8:ffff::2]:1234",
			want:       "2001:db8::1",
		},
		{
			name:           "Empty trusted proxies disables header trust completely",
			trustedProxies: []string{},
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.1",
			},
			remoteAddr: "127.0.0.1:1234",
			want:       "127.0.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ResetDefaultTrustedProxies()
			if tt.trustedProxies != nil {
				if err := SetTrustedProxies(tt.trustedProxies); err != nil {
					t.Fatalf("SetTrustedProxies failed: %v", err)
				}
			}

			req := httptest.NewRequest(http.MethodGet, "http://example.local/", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			req.RemoteAddr = tt.remoteAddr

			got := GetClientIP(req)
			if got != tt.want {
				t.Fatalf("GetClientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSetTrustedProxies_Validation(t *testing.T) {
	t.Cleanup(ResetDefaultTrustedProxies)

	if err := SetTrustedProxies([]string{"192.168.1.1", "10.0.0.0/8", "::1"}); err != nil {
		t.Fatalf("expected valid proxies to succeed, got: %v", err)
	}
	if err := SetTrustedProxies([]string{"not-a-cidr/99"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	if err := SetTrustedProxies([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}
