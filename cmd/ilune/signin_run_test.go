package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// startPlane is an in-memory control plane for the cycles of ilune run. It
// records each ping, and when it arrived.
type startPlane struct {
	older bool // refuses sign-in results, as a control plane that does not know them
	start time.Time
	mu    sync.Mutex
	pings []startPing
}

type startPing struct {
	at      time.Duration
	run     bool
	signIns map[string]signInReport
}

func (p *startPlane) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, `[]`
	if r.URL.Path == "/api/v1/ping" {
		var report pingReport
		_ = json.NewDecoder(r.Body).Decode(&report)
		ping := startPing{at: time.Since(p.start), run: report.Run, signIns: map[string]signInReport{}}
		for _, source := range report.Sources {
			if source.SignIn != nil {
				ping.signIns[source.Name] = *source.SignIn
			}
		}
		p.mu.Lock()
		p.pings = append(p.pings, ping)
		p.mu.Unlock()
		body = `{"scanner":"ci","configured":[],"scan_requests":[]}`
		if p.older && len(ping.signIns) > 0 {
			status = http.StatusBadRequest
			body = `{"detail":"can't decode JSON body: json: unknown field \"sign_in\""}`
		}
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

// signIns returns the pings that carried a result.
func (p *startPlane) signIns() []startPing {
	p.mu.Lock()
	defer p.mu.Unlock()
	var with []startPing
	for _, ping := range p.pings {
		if len(ping.signIns) > 0 {
			with = append(with, ping)
		}
	}
	return with
}

// startingService returns an ilune run of the sources that talks to plane.
func startingService(t *testing.T, plane *startPlane, sources map[string]roundTripper) *service {
	t.Helper()
	config := probeSources(t, "https://ilune.example.test", sources)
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
	return &service{
		file: file, up: up, report: report,
		stdout: &lockedWriter{w: io.Discard}, stderr: &lockedWriter{w: io.Discard},
	}
}

// hangs is a source that never answers.
func hangs(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// slow is a source that answers after d.
func slow(d time.Duration) roundTripper {
	return func(r *http.Request) (*http.Response, error) {
		if err := sleep(r.Context(), d); err != nil {
			return nil, err
		}
		return answers(200, 200)(r)
	}
}

// The first cycle checks in before any test and does not wait for one. Each
// source is then tested once, and its result is sent with how old it is. A
// source that hangs sends nothing and holds back no other.
func TestRunTestsEachSignInOnceAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &startPlane{start: time.Now()}
		s := startingService(t, plane, map[string]roundTripper{
			"hung": hangs, "slow": slow(20 * time.Second), "quick": answers(401, 401),
		})
		s.cycle(t.Context())
		if time.Since(plane.start) != 0 {
			t.Errorf("the first cycle took %s", time.Since(plane.start))
		}
		s.cycle(t.Context())
		time.Sleep(10 * time.Minute)
		s.signInTests.Wait()
		if ended := time.Since(plane.start); ended != 10*time.Minute {
			t.Errorf("the hung test was still running at %s", ended)
		}
		got := plane.signIns()
		if len(got) != 2 || got[0].run || got[1].run {
			t.Fatalf("pings with results = %+v, want one for quick and one for slow", got)
		}
		if want := (signInReport{Result: "sign_in_failed"}); got[0].signIns["quick"] != want {
			t.Errorf("first = %+v, want quick's refusal", got[0])
		}
		// Each of the two areas takes 20 seconds, and the age counts from the start.
		want := signInReport{Result: "signed_in", AgeSeconds: 40}
		if got[1].at != 40*time.Second || got[1].signIns["slow"] != want {
			t.Errorf("second = %+v, want slow's result, 40 seconds old", got[1])
		}
	})
}

// Stopping ilune run ends the tests, and they send nothing afterwards.
func TestStoppingRunEndsItsSignInTests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &startPlane{start: time.Now()}
		s := startingService(t, plane, map[string]roundTripper{"hung": hangs})
		ctx, cancel := context.WithCancel(t.Context())
		s.cycle(ctx)
		time.Sleep(10 * time.Second)
		cancel()
		s.signInTests.Wait()
		if time.Since(plane.start) != 10*time.Second || len(plane.signIns()) != 0 {
			t.Errorf("ended after %s with %+v, want at once and nothing sent",
				time.Since(plane.start), plane.signIns())
		}
	})
}

// A control plane that refuses sign-in results is told once, and ilune run sends
// it no more until it starts again.
func TestRunStopsSendingSignInsToAnOlderControlPlane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &startPlane{older: true, start: time.Now()}
		s := startingService(t, plane, map[string]roundTripper{
			"first": answers(200, 200), "second": slow(10 * time.Second),
		})
		var stderr strings.Builder
		s.stderr = &lockedWriter{w: &stderr}
		s.cycle(t.Context())
		s.signInTests.Wait()
		if got := plane.signIns(); len(got) != 1 ||
			strings.Count(stderr.String(), "upgrade ilune-server") != 1 {
			t.Errorf("%d pings with results, want 1 and one note: %s", len(got), stderr.String())
		}
	})
}
