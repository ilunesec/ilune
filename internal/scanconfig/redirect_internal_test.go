package scanconfig

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// This test covers data requests. The Vault and Azure tests cover signing in,
// which uses the same transport.
func TestBrokenRedirectsNeverQuoteTheLocation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://idp.example/%zz?code=DATA-CODE")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)
	p := Source{Name: "redirects", Hosts: []string{"127.0.0.1"}}
	client := p.Client(noSigner{}, server.Client().Transport)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		server.URL+"/items", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err == nil {
		_ = response.Body.Close()
		t.Fatalf("status %d, want an error", response.StatusCode)
	}
	if strings.Contains(err.Error(), "DATA-CODE") || !strings.Contains(err.Error(), "HTTP 302") {
		t.Errorf("error = %v, want the status without the Location", err)
	}
}
