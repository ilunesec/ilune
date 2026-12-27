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
	// refusal answers the first refusals pings that carry a result.
	refusal, refusals int
	start             time.Time
	mu                sync.Mutex
	pings             []startPing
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
		refused := len(ping.signIns) > 0 && p.refusals > 0
		if refused {
			p.refusals--
		}
		p.mu.Unlock()
		body = `{"scanner":"ci","configured":[],"scan_requests":[]}`
		if p.older && len(ping.signIns) > 0 {
			status = http.StatusBadRequest
			body = `{"detail":"can't decode JSON body: json: unknown field \"sign_in\""}`
		}
		if refused {
			status, body = p.refusal, `{"detail":"no"}`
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
		every: defaultCycle,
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

// A result that the control plane could not take is sent again every cycle,
// without another test, until it is accepted. Its age says when it was tested.
func TestRunSendsASignInAgainUntilItIsAccepted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &startPlane{start: time.Now(), refusal: http.StatusInternalServerError, refusals: 2}
		s := startingService(t, plane, map[string]roundTripper{"quick": answers(200, 200)})
		var stderr strings.Builder
		s.stderr = &lockedWriter{w: &stderr}
		s.cycle(t.Context())
		s.signInTests.Wait()
		got := plane.signIns()
		if len(got) != 3 {
			t.Fatalf("pings with the result = %+v, want two refused and one accepted", got)
		}
		want := signInReport{Result: "signed_in", AgeSeconds: 60}
		if got[2].at != time.Minute || got[2].signIns["quick"] != want {
			t.Errorf("accepted = %+v, want the result at 1m, 60 seconds old", got[2])
		}
		if n := strings.Count(stderr.String(), "report the sign-in of quick"); n != 1 {
			t.Errorf("the failure was noted %d times, want once: %s", n, stderr.String())
		}
	})
}

// A result that the control plane refuses, or that is older than it takes, is
// not sent again.
func TestRunGivesUpOnASignInThatCannotBeAccepted(t *testing.T) {
	for name, tt := range map[string]struct {
		status, want int
	}{
		"refused": {http.StatusForbidden, 1},
		// One send each 30 seconds for the day the control plane accepts.
		"too old": {http.StatusInternalServerError, 24*60*2 + 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				plane := &startPlane{start: time.Now(), refusal: tt.status, refusals: 1 << 30}
				s := startingService(t, plane, map[string]roundTripper{"quick": answers(200, 200)})
				s.cycle(t.Context())
				s.signInTests.Wait()
				if got := len(plane.signIns()); got != tt.want {
					t.Errorf("%d pings with the result, want %d", got, tt.want)
				}
			})
		})
	}
}

// Stopping ilune run ends the sending too.
func TestStoppingRunEndsTheSendingOfASignIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plane := &startPlane{
			start: time.Now(), refusal: http.StatusInternalServerError, refusals: 1 << 30,
		}
		s := startingService(t, plane, map[string]roundTripper{"quick": answers(200, 200)})
		ctx, cancel := context.WithCancel(t.Context())
		s.cycle(ctx)
		time.Sleep(45 * time.Second)
		cancel()
		s.signInTests.Wait()
		if time.Since(plane.start) != 45*time.Second || len(plane.signIns()) != 2 {
			t.Errorf("ended at %s after %d sends, want at 45s after 2", time.Since(plane.start),
				len(plane.signIns()))
		}
	})
}
