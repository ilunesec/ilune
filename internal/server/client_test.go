package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestClientOfReadsForwardedAddressesOnlyFromTrustedProxies(t *testing.T) {
	trusted, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.7")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	tests := []struct {
		name      string
		peer      string
		forwarded []string
		want      string
	}{
		{"no proxy", "203.0.113.9:4000", nil, "203.0.113.9"},
		{"untrusted peer forges a header", "203.0.113.9:4000", []string{"198.51.100.1"}, "203.0.113.9"},
		{"trusted proxy", "10.1.2.3:4000", []string{"198.51.100.1"}, "198.51.100.1"},
		{"trusted proxy without a header", "10.1.2.3:4000", nil, "10.1.2.3"},
		{
			"caller prepends a forged address", "10.1.2.3:4000",
			[]string{"6.6.6.6, 198.51.100.1"},
			"198.51.100.1",
		},
		{
			"chain of trusted proxies", "192.0.2.7:4000",
			[]string{"198.51.100.1, 10.9.9.9"},
			"198.51.100.1",
		},
		{
			"header repeated by each proxy", "192.0.2.7:4000",
			[]string{"198.51.100.1", "10.9.9.9"},
			"198.51.100.1",
		},
		{"every hop trusted", "10.1.2.3:4000", []string{"10.0.0.1, 10.0.0.2"}, "10.0.0.1"},
		{"entry with a port", "10.1.2.3:4000", []string{"198.51.100.1:5555"}, "198.51.100.1"},
		{"IPv6 entry with a port", "10.1.2.3:4000", []string{"[2001:db8::1]:5555"}, "2001:db8::1"},
		{"entry that is not an address", "10.1.2.3:4000", []string{"unknown"}, "10.1.2.3"},
		{
			"garbage left of a good hop", "10.1.2.3:4000",
			[]string{"garbage, 198.51.100.1"},
			"198.51.100.1",
		},
		{"IPv4 peer in IPv6 form", "[::ffff:203.0.113.9]:4000", nil, "203.0.113.9"},
		{"IPv6 peer with a zone", "[fe80::1%eth0]:4000", nil, "fe80::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			r.RemoteAddr = tt.peer
			for _, value := range tt.forwarded {
				r.Header.Add("X-Forwarded-For", value)
			}
			if got := clientOf(r, trusted).Address; got != netip.MustParseAddr(tt.want) {
				t.Errorf("address = %v, want %s", got, tt.want)
			}
		})
	}
}

func TestClientOfWithoutAPeerAddress(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.RemoteAddr = "@"
	if got := clientOf(r, nil).Address; got.IsValid() {
		t.Errorf("address = %v, want none for a peer that is not an IP address", got)
	}
}

func TestClientOfBoundsTheUserAgent(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("User-Agent", "ilune/1.0\x7f (linux;\tarm64) \xff"+strings.Repeat("é", 600))
	got := clientOf(r, nil).Agent
	if !strings.HasPrefix(got, "ilune/1.0 (linux;arm64) éé") {
		t.Errorf("agent = %q, want control characters and invalid UTF-8 dropped", got[:30])
	}
	if n := len([]rune(got)); n != maxClientLength {
		t.Errorf("agent has %d characters, want %d", n, maxClientLength)
	}
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := ParseTrustedProxies(
		" 10.0.0.0/8 ,,2001:db8::/32,192.0.2.7,::ffff:192.0.2.8, 10.1.2.3/8")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	want := []string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.7/32", "192.0.2.8/32", "10.0.0.0/8"}
	if len(got) != len(want) {
		t.Fatalf("ParseTrustedProxies = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("proxy %d = %v, want %s", i, got[i], want[i])
		}
	}
	if none, err := ParseTrustedProxies(""); err != nil || none != nil {
		t.Errorf("ParseTrustedProxies(\"\") = %v, %v; want none", none, err)
	}
	for _, bad := range []string{"proxy.example", "10.0.0.0/33", "10.0.0.1:80"} {
		if _, err := ParseTrustedProxies(bad); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("ParseTrustedProxies(%q) error = %v, want one naming the entry", bad, err)
		}
	}
}
