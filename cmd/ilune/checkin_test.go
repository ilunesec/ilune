package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ilunesec/ilune/sdk"
)

// scanPlane is an in-memory control plane for one scan round, so that synctest
// can run the round on virtual time. It records when each check-in arrives.
type scanPlane struct {
	start   time.Time
	ping    func(*http.Request) int // the status of a check-in; nil answers 200
	mu      sync.Mutex
	at      []time.Duration
	runs    int // check-ins that set run
	uploads atomic.Int32
}

func (p *scanPlane) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusCreated, `{"id": "r", "state": "complete"}`
	if r.URL.Path == "/api/v1/ping" {
		var report map[string]any
		_ = json.NewDecoder(r.Body).Decode(&report)
		p.mu.Lock()
		p.at = append(p.at, time.Since(p.start))
		if report["run"] == true {
			p.runs++
		}
		p.mu.Unlock()
		status = http.StatusOK
		if p.ping != nil {
			status = p.ping(r)
		}
		// The reply asks for a scan, which a check-in must not start.
		body = `{"scanner":"ci","configured":["test"],"scan_requests":[{"source":"test"}]}`
	} else {
		p.uploads.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func (p *scanPlane) checkIns() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.at)
}

// scanRound returns a round of ilune run that talks to plane and scans the file's one source.
func scanRound(
	t *testing.T, plane *scanPlane, stderr io.Writer,
	discover func(context.Context, sdk.Emitter) error,
) func(context.Context) {
	t.Helper()
	config := runConfig(t, "https://ilune.example.test", discover)
	file, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	up, err := serverUploader(file)
	if err != nil {
		t.Fatal(err)
	}
	up.client = &http.Client{Transport: plane}
	report := newPingReport(file)
	report.Run = true
	s := &service{
		file: file, up: up, report: report,
		stdout: &lockedWriter{w: io.Discard}, stderr: &lockedWriter{w: stderr},
	}
	sources := []iluneSource{{
		ID: fakeSourceID, Name: "test", Integration: "fake",
		Config: map[string]string{"tenant_id": "1111"},
	}}
	work := []requestedScan{{source: file.Sources["test"]}}
	return func(ctx context.Context) {
		plane.start = time.Now()
		s.scanAll(ctx, work, sources)
	}
}

// scanFor is a scan that takes d.
func scanFor(d time.Duration, scans *atomic.Int32) func(context.Context, sdk.Emitter) error {
	return func(ctx context.Context, e sdk.Emitter) error {
		scans.Add(1)
		if err := sleep(ctx, d); err != nil {
			return err
		}
		return completeScan()(ctx, e)
	}
}

// While it scans, ilune run checks in every 30 seconds without asking for work,
// so that Ilune knows it is alive. Nothing is sent once the round has ended.
func TestRunChecksInWhileItScans(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &scanPlane{}
		var scans atomic.Int32
		round := scanRound(t, plane, io.Discard, scanFor(100*time.Second, &scans))
		round(t.Context())
		time.Sleep(time.Hour)
		want := []time.Duration{30 * time.Second, 60 * time.Second, 90 * time.Second}
		if got := plane.checkIns(); !slices.Equal(got, want) {
			t.Errorf("check-ins at %v, want %v", got, want)
		}
		if plane.runs != 0 || scans.Load() != 1 || plane.uploads.Load() != 1 {
			t.Errorf("%d check-ins set run, %d scans, %d uploads; want 0, 1 and 1", plane.runs,
				scans.Load(), plane.uploads.Load())
		}
	})
}

// Stopping ilune run ends the check-ins too.
func TestRunStopsCheckingInWhenStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &scanPlane{}
		var scans atomic.Int32
		round := scanRound(t, plane, io.Discard, scanFor(time.Hour, &scans))
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		round(ctx)
		time.Sleep(time.Hour)
		want := []time.Duration{30 * time.Second}
		if got := plane.checkIns(); !slices.Equal(got, want) {
			t.Errorf("check-ins at %v, want %v", got, want)
		}
	})
}

// A round waits for a check-in that is still under way, so none outlives it.
func TestARoundWaitsForItsCheckIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ended atomic.Bool
		plane := &scanPlane{ping: func(r *http.Request) int {
			<-r.Context().Done()
			time.Sleep(time.Second)
			ended.Store(true)
			return http.StatusOK
		}}
		var scans atomic.Int32
		round := scanRound(t, plane, io.Discard, scanFor(45*time.Second, &scans))
		round(t.Context())
		if !ended.Load() {
			t.Error("the round ended before its check-in did")
		}
	})
}

// A check-in that fails is noted once in each round, and the scan goes on.
func TestRunNotesAFailedCheckInOncePerRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &scanPlane{ping: func(*http.Request) int { return http.StatusServiceUnavailable }}
		var scans atomic.Int32
		var stderr strings.Builder
		round := scanRound(t, plane, &stderr, scanFor(5*time.Minute, &scans))
		for n := 1; n <= 2; n++ {
			round(t.Context())
			if got := strings.Count(stderr.String(), "check in during the scan"); got != n {
				t.Errorf("after round %d: %d notes, want %d: %s", n, got, n, stderr.String())
			}
		}
		if strings.Contains(stderr.String(), "trying again") || plane.uploads.Load() != 2 {
			t.Errorf("%d uploads; want 2 and no retry noted: %s", plane.uploads.Load(),
				stderr.String())
		}
	})
}
