package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// A server that fails on its own also stops the scheduler. Without that, serve would wait for ever
// for a scheduler that only stops when the process is cancelled.
func TestServeStopsTheSchedulerWhenTheServerFails(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close() // Serve fails at once on a closed listener.
	start := func(ctx context.Context) <-chan struct{} {
		stopped := make(chan struct{})
		go func() {
			<-ctx.Done()
			close(stopped)
		}()
		return stopped
	}
	done := make(chan error, 1)
	server := &http.Server{ReadHeaderTimeout: time.Second}
	go func() { done <- serveUntilDone(t.Context(), server, listener, start) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("serveUntilDone = nil, want the server's failure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveUntilDone did not return after the server failed")
	}
}

// The control plane removes upload spool files left in TMPDIR before it opens the database, and
// logs what it removed, even if start-up then fails.
func TestServeRemovesStaleSpoolsFirst(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	stale := filepath.Join(dir, "ilune-upload-1.ndjson")
	if err := os.WriteFile(stale, []byte("left"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))
	err := serve(t.Context(), logger, serveConfig{databaseURL: "postgres://%zz"},
		"127.0.0.1:0")
	if err == nil {
		t.Fatal("serve = nil, want the database URL refused")
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("%s is still there (%v)", stale, err)
	}
	if !strings.Contains(out.String(), `"removed_files":1`) ||
		!strings.Contains(out.String(), `"removed_bytes":4`) {
		t.Errorf("log = %s, want the removed spool counted", out.String())
	}
}

// ILUNE_REQUIRE_TOTP is read as Dex reads it, true or false. Any other value stops the server at
// start-up, so that it is not taken as false.
func TestRequireTOTPSetting(t *testing.T) {
	t.Setenv(databaseURLVariable, "postgres://ilune")
	t.Setenv("ILUNE_OIDC_ISSUER", "https://dex.example")
	t.Setenv("ILUNE_OIDC_AUDIENCE", "ilune")
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		t.Setenv(requireTOTPVariable, value)
		config, err := loadServeConfig()
		if err != nil || config.requireTOTP != want {
			t.Errorf("%s=%q: requireTOTP %v, err %v; want %v", requireTOTPVariable, value,
				config.requireTOTP, err, want)
		}
	}
	for _, value := range []string{"TRUE", "yes", "1", " true"} {
		t.Setenv(requireTOTPVariable, value)
		if _, err := loadServeConfig(); err == nil ||
			!strings.Contains(err.Error(), requireTOTPVariable+" must be true or false") {
			t.Errorf("%s=%q: err = %v, want it refused", requireTOTPVariable, value, err)
		}
	}
}
