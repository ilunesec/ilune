package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/signin"
)

// dexWrites stands in for the connector writes, which these tests never make.
type dexWrites = signin.Connectors

// countingDex answers the provider list, counting the reads, and fails while
// fail is set. When gate is set, a read signals entered and waits for gate.
type countingDex struct {
	dexWrites
	mu      sync.Mutex
	name    string
	fail    bool
	reads   atomic.Int32
	entered chan struct{}
	gate    chan struct{}
}

func (d *countingDex) Connectors(ctx context.Context) ([]dexadmin.Connector, error) {
	d.reads.Add(1)
	if d.gate != nil {
		d.entered <- struct{}{}
		select {
		case <-d.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return nil, errors.New("dex is down")
	}
	return []dexadmin.Connector{{ID: "sso", Type: "oidc", Name: d.name, Config: []byte(`{}`)}}, nil
}

func (d *countingDex) set(name string, fail bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.name, d.fail = name, fail
}

// clock is a settable time for signInNames.
type clock struct{ at time.Time }

func (c *clock) now() time.Time        { return c.at }
func (c *clock) pass(by time.Duration) { c.at = c.at.Add(by) }

func newNames(dex *countingDex) (*signInNames, *signin.Service, *clock) {
	at := &clock{at: time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)}
	return &signInNames{now: at.now}, &signin.Service{Dex: dex}, at
}

// Names are read again after 30 seconds. After a failed read there is no name,
// and the next try is after 5 seconds.
func TestSignInNamesFreshnessAndRetry(t *testing.T) {
	dex := &countingDex{name: "Contoso"}
	names, service, at := newNames(dex)
	ctx := context.Background()
	expect := func(step, want string, reads int32, wantErr bool) {
		t.Helper()
		name, ok, err := names.name(ctx, service, "sso")
		if ok != (want != "") || name != want || dex.reads.Load() != reads ||
			(err != nil) != wantErr {
			t.Errorf("%s: name %q %v, err %v, %d reads; want %q, %d reads, error %v",
				step, name, ok, err, dex.reads.Load(), want, reads, wantErr)
		}
	}
	expect("first call", "Contoso", 1, false)
	dex.set("Contoso staff", false)
	at.pass(29 * time.Second)
	expect("within 30 seconds", "Contoso", 1, false)
	at.pass(time.Second)
	expect("after 30 seconds", "Contoso staff", 2, false)
	dex.set("Contoso staff", true)
	at.pass(signInNamesFresh)
	expect("a failed read", "", 3, true)
	at.pass(4 * time.Second)
	expect("within 5 seconds of the failure", "", 3, false)
	dex.set("Renamed", false)
	at.pass(time.Second)
	expect("5 seconds after the failure", "Renamed", 4, false)
	names.forget(ctx)
	dex.set("Renamed again", false)
	expect("after forget", "Renamed again", 5, false)
}

// Callers share one read. A caller that stops waiting gets errNoTurn, and the
// read goes on.
func TestSignInNamesOneReadAtATime(t *testing.T) {
	dex := &countingDex{
		name: "Contoso", entered: make(chan struct{}, 4), gate: make(chan struct{}),
	}
	names, service, _ := newNames(dex)
	results := make(chan string, 2)
	call := func() {
		name, _, _ := names.name(context.Background(), service, "sso")
		results <- name
	}
	go call()
	<-dex.entered
	go call()
	gaveUp, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := names.name(gaveUp, service, "sso"); !errors.Is(err, errNoTurn) {
		t.Errorf("a caller that gave up: error = %v, want errNoTurn", err)
	}
	close(dex.gate)
	for range 2 {
		if name := <-results; name != "Contoso" {
			t.Errorf("name = %q, want Contoso", name)
		}
	}
	if reads := dex.reads.Load(); reads != 1 {
		t.Errorf("Dex was read %d times, want once", reads)
	}
}

// A read started by a caller that leaves runs on, so the names it finds are
// kept for everyone, not a cancellation recorded as a failure.
func TestSignInNamesReadOutlivesItsCaller(t *testing.T) {
	dex := &countingDex{
		name: "Contoso", entered: make(chan struct{}, 1), gate: make(chan struct{}),
	}
	names, service, _ := newNames(dex)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := names.name(ctx, service, "sso")
		done <- err
	}()
	<-dex.entered
	cancel()
	close(dex.gate)
	if err := <-done; err != nil {
		t.Errorf("the read failed with its caller: %v", err)
	}
	dex.gate = nil
	if name, ok, _ := names.name(context.Background(), service, "sso"); !ok || name != "Contoso" ||
		dex.reads.Load() != 1 {
		t.Errorf("after the caller left: name %q %v, %d reads; want Contoso from the one read",
			name, ok, dex.reads.Load())
	}
}
