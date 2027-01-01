package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/signin"
)

// callbackSecret must reach Dex and never the log.
const callbackSecret = "SECRET-VALUE-MUST-NEVER-APPEAR"

// startingDex keeps connectors in memory and refuses the first reads, as Dex
// does while it is still starting.
type startingDex struct {
	connectors []dexadmin.Connector
	refusals   int
	lists      int
	// hang makes each refused read wait until the caller gives up.
	hang bool
}

func (d *startingDex) Connectors(ctx context.Context) ([]dexadmin.Connector, error) {
	d.lists++
	if d.lists <= d.refusals && d.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if d.lists <= d.refusals {
		return nil, errors.New("connection refused")
	}
	return d.connectors, nil
}

func (d *startingDex) CreateConnector(_ context.Context, c dexadmin.Connector) error {
	d.connectors = append(d.connectors, c)
	return nil
}

func (*startingDex) UpdateConnector(context.Context, dexadmin.Connector) error { return nil }

func (*startingDex) DeleteConnector(context.Context, string) error { return nil }

const (
	oldIssuer = "https://old.example.test/dex"
	newIssuer = "https://new.example.test/dex"
)

// savedUnder adds a provider to dex as the control plane at issuer would.
func savedUnder(t *testing.T, dex *startingDex, issuer, name string) string {
	t.Helper()
	provider, err := (&signin.Service{Dex: dex, Issuer: issuer}).Create(t.Context(),
		signin.Settings{
			Type: signin.TypeGitHub, Name: name, ClientID: "Ov23li",
			ClientSecret: callbackSecret, Orgs: []string{"acme"},
		})
	if err != nil {
		t.Fatal(err)
	}
	return provider.ID
}

// A provider saved under the old issuer is named in a warning with the redirect URI to register,
// once Dex answers. A provider saved under the current issuer is not. The secret never reaches the
// log.
func TestWarnStaleCallbacks(t *testing.T) {
	dex := &startingDex{refusals: 2}
	stale := savedUnder(t, dex, oldIssuer, "Old GitHub")
	current := savedUnder(t, dex, newIssuer, "New GitHub")
	var log bytes.Buffer
	warnStaleCallbacks(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)),
		&signin.Service{Dex: dex, Issuer: newIssuer}, quickRetry)

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"provider":"`+stale+`"`) ||
		!strings.Contains(lines[0], `"redirect_uri":"`+newIssuer+`/callback"`) ||
		!strings.Contains(lines[0], `"saved_redirect_uri":"`+oldIssuer+`/callback"`) {
		t.Errorf("log = %s; want one warning naming %s and both callbacks", log.String(), stale)
	}
	if strings.Contains(log.String(), current) {
		t.Errorf("the log names %s, saved under the current issuer: %s", current, log.String())
	}
	if strings.Contains(log.String(), callbackSecret) {
		t.Errorf("the log holds the provider's secret: %s", log.String())
	}
}

// quickRetry asks three times without waiting.
var quickRetry = callbackRetry{attempts: 3, timeout: time.Second}

// When Dex refuses or hangs on every try, the log says that the check was not made. Silence would
// look as if every redirect URI matched.
func TestWarnStaleCallbacksWhenDexNeverAnswers(t *testing.T) {
	for _, tt := range []struct {
		hang bool
		why  string
	}{{false, "connection refused"}, {true, "deadline exceeded"}} {
		dex := &startingDex{refusals: 3, hang: tt.hang}
		savedUnder(t, dex, oldIssuer, "Old GitHub")
		var log bytes.Buffer
		retry := quickRetry
		retry.timeout = time.Millisecond
		warnStaleCallbacks(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)),
			&signin.Service{Dex: dex, Issuer: newIssuer}, retry)
		if dex.lists != 3 || !strings.Contains(log.String(), "could not check") ||
			!strings.Contains(log.String(), tt.why) {
			t.Errorf("hang %v: after %d reads, log = %s; want 3 and a warning that says %q",
				tt.hang, dex.lists, log.String(), tt.why)
		}
	}
}

// A control plane that stops while Dex is starting stops asking and logs
// nothing, whether it stops between two asks or during the last.
func TestWarnStaleCallbacksStopsWithTheServer(t *testing.T) {
	for _, attempts := range []int{1, callbackCheck.attempts} {
		dex := &startingDex{refusals: 1}
		savedUnder(t, dex, oldIssuer, "Old GitHub")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var log bytes.Buffer
		warnStaleCallbacks(ctx, slog.New(slog.NewJSONHandler(&log, nil)),
			&signin.Service{Dex: dex, Issuer: newIssuer},
			callbackRetry{attempts: attempts, every: callbackCheck.every, timeout: time.Second})
		if dex.lists > 1 || log.Len() != 0 {
			t.Errorf("%d attempts: after %d reads, log = %s; want at most 1 read and no log", attempts,
				dex.lists, log.String())
		}
	}
}

// Stopping the background callback check cancels an in-flight Dex read and waits
// for the goroutine to exit before returning.
func TestStartCallbackCheckStopsBeforeClose(t *testing.T) {
	dex := &startingDex{refusals: 10, hang: true}
	savedUnder(t, dex, oldIssuer, "Old GitHub")
	var log bytes.Buffer
	stop := startCallbackCheck(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)),
		&signin.Service{Dex: dex, Issuer: newIssuer},
		callbackRetry{attempts: 10, every: time.Hour, timeout: time.Hour})

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		stop()
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("startCallbackCheck stop did not return promptly")
	}
	if dex.lists > 1 || log.Len() != 0 {
		t.Errorf("after %d reads, log = %s; want at most 1 read and no log", dex.lists,
			log.String())
	}
}
