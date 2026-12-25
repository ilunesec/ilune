package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/cli"
)

func TestHealthcheck(t *testing.T) {
	serve := func(status int) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(status)
		}))
		t.Cleanup(server.Close)
		return strings.TrimPrefix(server.URL, "http://")
	}
	// A /readyz that redirects to a page answering 200 is not ready.
	ready := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ready.Close)
	redirecting := httptest.NewServer(http.RedirectHandler(ready.URL+"/elsewhere", http.StatusFound))
	t.Cleanup(redirecting.Close)
	// net/http quotes a Location it cannot parse. The password in it must not reach stderr.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://x/%zz?password=hunter2")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(broken.Close)
	stopped := httptest.NewServer(http.NotFoundHandler())
	unreachable := strings.TrimPrefix(stopped.URL, "http://")
	stopped.Close()
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"ready", []string{"--address", serve(http.StatusOK)}, cli.ExitOK},
		{"database down", []string{"--address", serve(http.StatusServiceUnavailable)}, cli.ExitFailed},
		{"not listening", []string{"--address", unreachable}, cli.ExitFailed},
		{"unknown flag", []string{"-nope"}, cli.ExitUsage},
		{"extra argument", []string{"extra"}, cli.ExitUsage},
		{
			"redirect",
			[]string{"--address", strings.TrimPrefix(redirecting.URL, "http://")},
			cli.ExitFailed,
		},
		{
			"broken redirect",
			[]string{"--address", strings.TrimPrefix(broken.URL, "http://")},
			cli.ExitFailed,
		},
		{"not host:port", []string{"--address", "user:hunter2@127.0.0.1:badport"}, cli.ExitUsage},
		{"user info", []string{"--address", "user:hunter2@127.0.0.1:8080"}, cli.ExitUsage},
		{"another host", []string{"--address", "example.com:8080"}, cli.ExitUsage},
		{"a private address", []string{"--address", "10.0.0.5:8080"}, cli.ExitUsage},
		{"a query in the host", []string{"--address", "127.0.0.1?x:9000"}, cli.ExitUsage},
		{"a fragment in the host", []string{"--address", "localhost#x:9000"}, cli.ExitUsage},
		{"port zero", []string{"--address", "127.0.0.1:0"}, cli.ExitUsage},
		{"IPv6 without brackets", []string{"--address", "::1:8080"}, cli.ExitUsage},
		{
			"localhost",
			[]string{
				"--address",
				strings.Replace(serve(http.StatusOK), "127.0.0.1", "localhost", 1),
			},
			cli.ExitOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"healthcheck"}, tt.args...)
			code, _, stderr := runCommand(t, context.Background(), args...)
			if code != tt.want {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tt.want, stderr)
			}
			if strings.Contains(stderr, "hunter2") {
				t.Errorf("stderr repeats a password from -address: %s", stderr)
			}
		})
	}
}

// The URL is built from the parsed address, so it has exactly the loopback host and port that were
// given.
func TestLoopbackReadyz(t *testing.T) {
	for address, want := range map[string]string{
		"127.0.0.1:8080": "http://127.0.0.1:8080/readyz",
		"127.0.0.2:80":   "http://127.0.0.2:80/readyz",
		"[::1]:8080":     "http://[::1]:8080/readyz",
		"localhost:9000": "http://localhost:9000/readyz",
	} {
		if got, ok := loopbackReadyz(address); !ok || got != want {
			t.Errorf("loopbackReadyz(%q) = %q, %v; want %q", address, got, ok, want)
		}
	}
}
