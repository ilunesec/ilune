package azure

import "testing"

// A next link must be https on the same host, so that it cannot send the
// credential elsewhere. Port 443 is the same as no port.
func TestSameHostChecksSchemeHostAndPort(t *testing.T) {
	const host = "myvault.vault.azure.net"
	tests := []struct {
		name, link, host string
		ok               bool
	}{
		{"same host", "https://myvault.vault.azure.net/secrets?$skiptoken=1", host, true},
		{"explicit default port", "https://myvault.vault.azure.net:443/secrets", host, true},
		{
			"default port on the host only", "https://myvault.vault.azure.net/secrets",
			host + ":443", true,
		},
		{"same other port", "https://127.0.0.1:8443/x", "127.0.0.1:8443", true},
		{"host case differs", "https://MYVAULT.Vault.Azure.Net/secrets", host, true},
		{"scheme case differs", "HTTPS://myvault.vault.azure.net/secrets", host, true},
		{"plain http", "http://myvault.vault.azure.net/secrets", host, false},
		{"other scheme", "ftp://myvault.vault.azure.net/secrets", host, false},
		{"no scheme", "myvault.vault.azure.net/secrets", host, false},
		{"scheme-relative", "//myvault.vault.azure.net/secrets", host, false},
		{"path only", "/secrets?$skiptoken=1", host, false},
		{"other port", "https://myvault.vault.azure.net:8443/secrets", host, false},
		{"port dropped", "https://127.0.0.1/x", "127.0.0.1:8443", false},
		{"empty port", "https://myvault.vault.azure.net:/secrets", host, false},
		{"other vault", "https://evil.vault.azure.net/secrets", host, false},
		{
			"host as a subdomain", "https://myvault.vault.azure.net.evil.example/secrets",
			host, false,
		},
		{
			"host as user info", "https://myvault.vault.azure.net@evil.example/secrets",
			host, false,
		},
		{"host in the path", "https://evil.example/myvault.vault.azure.net/secrets", host, false},
		{"user info on the host", "https://user@myvault.vault.azure.net/secrets", host, false},
		{"empty user info on the host", "https://@myvault.vault.azure.net/secrets", host, false},
		{"unparseable", "https://myvault.vault.azure.net/%zz", host, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := sameHost(tt.link, tt.host)
			if (err == nil) != tt.ok {
				t.Fatalf("sameHost(%q, %q) error = %v, want ok %v", tt.link, tt.host, err, tt.ok)
			}
			want := ""
			if tt.ok {
				want = tt.link
			}
			if got != want {
				t.Errorf("sameHost(%q, %q) = %q, want %q", tt.link, tt.host, got, want)
			}
		})
	}
}

func TestSameHostEndsOnAnEmptyLink(t *testing.T) {
	got, err := sameHost("", "myvault.vault.azure.net")
	if got != "" || err != nil {
		t.Errorf("sameHost(\"\") = %q, %v, want no link and no error", got, err)
	}
}

// Key Vault's next links name port 443. The loop check must see them as the
// same page.
func TestPageKeyTreatsTheDefaultPortAsTheSamePage(t *testing.T) {
	first := pageKey("https://myvault.vault.azure.net/secrets?api-version=7.4")
	for _, link := range []string{
		"https://myvault.vault.azure.net:443/secrets?api-version=7.4",
		"https://MyVault.vault.azure.net/secrets?api-version=7.4",
	} {
		if got := pageKey(link); got != first {
			t.Errorf("pageKey(%q) = %q, want %q", link, got, first)
		}
	}
	other := pageKey("https://myvault.vault.azure.net/secrets?api-version=7.4&$skiptoken=2")
	if other == first || pageKey("") != "" {
		t.Errorf("pageKey(%q) = %q and pageKey(\"\") = %q: want a different page and no key",
			"...&$skiptoken=2", other, pageKey(""))
	}
}

// The vaultUri must use https and name a vault under the Key Vault suffix. User
// info is not part of the host.
func TestVaultHostChecksSchemeAndHost(t *testing.T) {
	tests := []struct {
		name, uri, host string
	}{
		{"vault host", "https://billing-kv.vault.azure.net/", "billing-kv.vault.azure.net"},
		{"no trailing slash", "https://billing-kv.vault.azure.net", "billing-kv.vault.azure.net"},
		{"host case differs", "https://Billing-KV.Vault.Azure.Net/", "Billing-KV.Vault.Azure.Net"},
		{
			"default port kept", "https://billing-kv.vault.azure.net:443/",
			"billing-kv.vault.azure.net:443",
		},
		{"plain http", "http://billing-kv.vault.azure.net/", ""},
		{"other scheme", "ftp://billing-kv.vault.azure.net/", ""},
		{"no scheme", "billing-kv.vault.azure.net", ""},
		{"empty", "", ""},
		{"Resource Manager", "https://management.azure.com/", ""},
		{"suffix without its dot", "https://evilvault.azure.net/", ""},
		{"suffix as a subdomain", "https://billing-kv.vault.azure.net.evil.example/", ""},
		{"suffix as user info", "https://billing-kv.vault.azure.net@evil.example/", ""},
		{"suffix in the path", "https://evil.example/billing-kv.vault.azure.net", ""},
		{"bare suffix", "https://.vault.azure.net/", ""},
		{"empty first label", "https://..vault.azure.net/", ""},
		{
			"user info dropped", "https://user@billing-kv.vault.azure.net/",
			"billing-kv.vault.azure.net",
		},
		{"unparseable", "https://billing-kv.vault.azure.net/%zz", ""},
	}
	s := &scan{vaultSuffix: vaultSuffix}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := vault{Name: "v"}
			v.Properties.VaultURI = tt.uri
			got, err := s.vaultHost(v)
			if (err == nil) != (tt.host != "") || got != tt.host {
				t.Errorf("vaultHost(%q) = %q, %v, want %q", tt.uri, got, err, tt.host)
			}
		})
	}
}
