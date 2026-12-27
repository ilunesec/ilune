package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/noresponse"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// The sign-in results that a ping can report. Only these words are sent, never
// an error's text, which can quote the source or the credential.
const (
	signedIn     = "signed_in"
	signInFailed = "sign_in_failed"
	unreachable  = "unreachable"
	setupFailed  = "setup_failed"
)

// How long ilune run waits for the test of one source.
const signInTestLimit = time.Minute

// signInReport is a source's sign-in result in a ping.
type signInReport struct {
	Result     string `json:"result"`
	AgeSeconds int    `json:"age_seconds"`
}

// signInWatch counts how the requests of one check ended, as they pass to the
// source.
type signInWatch struct {
	base http.RoundTripper
	// check ends the check. A request cut short by it says nothing about the source.
	check context.Context

	mu                                                    sync.Mutex
	answered, succeeded, unauthorized, noToken, down, odd int
}

// watchSignIn returns a copy of client whose requests are counted.
func watchSignIn(ctx context.Context, client *http.Client) (*http.Client, *signInWatch) {
	watch := &signInWatch{base: client.Transport, check: ctx}
	if watch.base == nil {
		watch.base = http.DefaultTransport
	}
	watched := *client
	watched.Transport = watch
	return &watched, watch
}

// RoundTrip implements http.RoundTripper.
func (w *signInWatch) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := w.base.RoundTrip(request)
	if w.check.Err() == nil {
		w.count(response, err)
	}
	return response, err
}

func (w *signInWatch) count(response *http.Response, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		switch fetch.Reason(&noresponse.Error{Err: err}) {
		case fetch.ReasonSignInFailed:
			w.noToken++
		case fetch.ReasonUnreachable:
			w.down++
		default:
			w.odd++
		}
		return
	}
	w.answered++
	switch {
	case response.StatusCode < http.StatusMultipleChoices:
		w.succeeded++
	case response.StatusCode == http.StatusUnauthorized:
		w.unauthorized++
	}
}

// result returns what the check proves about signing in, or "" if it proves
// nothing. read says that the connector could read an area.
func (w *signInWatch) result(read bool) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.succeeded == 0 {
		return w.failure()
	}
	if read {
		return signedIn
	}
	return ""
}

// failure is result for a check in which no request succeeded.
func (w *signInWatch) failure() string {
	if w.noToken > 0 {
		return signInFailed
	}
	if w.odd > 0 {
		return ""
	}
	switch {
	case w.down == 0 && w.answered > 0 && w.answered == w.unauthorized:
		return signInFailed
	case w.answered == 0 && w.down > 0:
		return unreachable
	}
	return ""
}

// sent says whether the check sent any request.
func (w *signInWatch) sent() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.answered+w.noToken+w.down+w.odd > 0
}

// signInTest is what a check of one source found about signing in.
type signInTest struct {
	name, result string
	started      time.Time
}

// report returns the test as a ping sends it, or nil if it proves nothing.
func (t signInTest) report() *signInReport {
	if t.result == "" {
		return nil
	}
	return &signInReport{Result: t.result, AgeSeconds: int(time.Since(t.started).Seconds())}
}

// addSignIns sets the results of the tests on the report's sources, by name. It
// copies the sources, because other pings use them at the same time.
func (r pingReport) addSignIns(tests ...signInTest) pingReport {
	sources := slices.Clone(r.Sources)
	for i, source := range sources {
		for _, test := range tests {
			if test.name == source.Name {
				sources[i].SignIn = test.report()
			}
		}
	}
	r.Sources = sources
	return r
}

// reportSignIns tests the sign-in of each source in the file, a few at a time, and sends each
// result in its own ping as soon as it is known. Those pings do not set run.
func (s *service) reportSignIns(ctx context.Context) {
	keys := slices.Sorted(maps.Keys(s.file.Sources))
	inTurn(ctx, len(keys), func(i int) {
		test := testSignIn(ctx, s.file.Sources[keys[i]])
		if test.result == "" || ctx.Err() != nil {
			return
		}
		s.note(fmt.Sprintf("tested the sign-in of %s: %s", keys[i], test.result))
		if s.up.noSignIns.Load() {
			return
		}
		report := s.report.addSignIns(test)
		report.Run = false
		if _, err := s.up.ping(ctx, report, s.note); err != nil && ctx.Err() == nil {
			s.note("report the sign-in of " + keys[i] + ": " + cli.EscapeError(err))
		}
	}, func(int) {})
}

// testSignIn checks one source for ilune run, for at most signInTestLimit.
func testSignIn(ctx context.Context, source scanconfig.Source) signInTest {
	ctx, cancel := context.WithTimeoutCause(ctx, signInTestLimit,
		errors.New("the sign-in test took too long"))
	defer cancel()
	return checkSource(ctx, source).signIn
}
