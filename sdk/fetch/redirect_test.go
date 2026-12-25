package fetch_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/sdk/fetch"
)

const brokenLocation = "https://host.example/%zz?token=REDIRECT-TOKEN"

// checkedClient serves handler through CheckLocations, as a source's client does.
func checkedClient(t *testing.T, handler http.HandlerFunc) (*fetch.Client, string, *int) {
	t.Helper()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	client := &fetch.Client{
		HTTP:  &http.Client{Transport: fetch.CheckLocations(server.Client().Transport)},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	return client, server.URL, &requests
}

// net/http's own error for a Location it cannot parse quotes the raw header, so
// a broken redirect from a source could put a token into a warning.
func TestBrokenRedirectsAreReportedWithoutTheLocation(t *testing.T) {
	tests := map[string]struct {
		handler  http.HandlerFunc
		status   string
		requests int
	}{
		"first response": {
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", brokenLocation)
				w.WriteHeader(http.StatusFound)
			},
			status: "HTTP 302", requests: 1,
		},
		"after a redirect": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					http.Redirect(w, r, "/next/SESSION-PATH?page=2", http.StatusFound)
					return
				}
				w.Header().Set("Location", brokenLocation)
				w.WriteHeader(http.StatusTemporaryRedirect)
			},
			status: "HTTP 307", requests: 2,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client, base, requests := checkedClient(t, tt.handler)
			var out struct{}
			_, err := client.Get(context.Background(), base+"/start", &out)
			if err == nil || strings.Contains(err.Error(), "REDIRECT-TOKEN") ||
				strings.Contains(err.Error(), "SESSION-PATH") ||
				!strings.Contains(err.Error(), "/start: "+tt.status) {
				t.Errorf("error = %v, want the request path and %s without the Location",
					err, tt.status)
			}
			if *requests != tt.requests {
				t.Errorf("requests = %d, want %d: the same redirect would come back",
					*requests, tt.requests)
			}
		})
	}
}

func TestRedirectsAreStillFollowed(t *testing.T) {
	client, base, _ := checkedClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next?page=2", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `{"name":"next"}`)
	})
	var out struct {
		Name string `json:"name"`
	}
	_, err := client.Get(context.Background(), base+"/start", &out)
	if err != nil || out.Name != "next" {
		t.Errorf("Get = %+v, %v; want the redirect target's body", out, err)
	}
}

type idleCloser struct {
	http.RoundTripper
	closed bool
}

func (c *idleCloser) CloseIdleConnections() { c.closed = true }

func TestCheckLocationsPassesOnCloseIdleConnections(t *testing.T) {
	inner := &idleCloser{}
	(&http.Client{Transport: fetch.CheckLocations(inner)}).CloseIdleConnections()
	if !inner.closed {
		t.Error("CloseIdleConnections did not reach the wrapped transport")
	}
}
