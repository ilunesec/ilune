// Package conformance is the test kit that every Ilune connector must pass. It
// runs a connector against a fake source that the author writes, without an Ilune
// server or a real account. It checks these rules:
//
//   - the metadata is valid, and required settings are enforced
//   - a clean run produces a valid stream, and two runs produce the same keys
//   - Check predicts coverage for every unit kind
//   - a scan of one unit kind asserts coverage only for that kind, or, for a
//     fan-out kind, only for its discovery unit and its instances
//   - the connector only reads: every request is a GET, a HEAD or a POST that it
//     declares read-only, and the runtime's read-only guard refuses none
//   - it recovers from throttling that asks it to retry
//   - if a request keeps failing, on any page, a unit ends incomplete
//   - once cancelled, it starts no new requests
//   - a secret value from the fake source never reaches the output
//
// Use it from a test in the connector's package:
//
//	func TestConformance(t *testing.T) {
//		conformance.Run(t, conformance.Fixture{Setup: ..., Config: ...})
//	}
//
// The fixture should cover every unit kind. At least one collection should have
// more than one page, because the suite injects faults into every request that
// the clean run makes. Put the marker SECRET-VALUE-MUST-NEVER-APPEAR in the
// fake responses wherever the real API could return a secret value, so that the
// suite can see whether the connector copies one.
package conformance

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// Fixture tells the suite how to run a connector against fake data.
type Fixture struct {
	// Setup returns a new connector and an HTTP client that reaches its fake
	// source. It is called once per run, so each run can have a fresh source.
	// The connector must not sleep for real between retries. The suite asks for
	// immediate retries with "Retry-After: 0".
	Setup func(t *testing.T) (sdk.Connector, *http.Client)
	// Config is the source configuration for the fake source.
	Config map[string]string
}

// Run runs every conformance check as a subtest.
func Run(t *testing.T, fixture Fixture) {
	t.Helper()
	clean := runOnce(context.Background(), t, fixture, nil, nil)
	t.Run("metadata", func(t *testing.T) { checkMetadata(t, fixture) })
	t.Run("required configuration", func(t *testing.T) { checkConfiguration(t, fixture) })
	t.Run("clean run", func(t *testing.T) { checkClean(t, clean) })
	t.Run("stable keys", func(t *testing.T) { checkStableKeys(t, fixture, clean) })
	t.Run("check predicts every unit", func(t *testing.T) { checkPredictions(t, fixture) })
	t.Run("read only", func(t *testing.T) { checkReadOnly(t, fixture, clean) })
	t.Run("throttling", func(t *testing.T) { checkThrottling(t, fixture, clean) })
	t.Run("fault injection", func(t *testing.T) { checkFaults(t, fixture, clean) })
	t.Run("cancellation", func(t *testing.T) { checkCancellation(t, fixture) })
	t.Run("scoped scan", func(t *testing.T) { checkScoped(t, fixture) })
	t.Run("no secret value in the output", func(t *testing.T) { checkSecrets(t, fixture, clean) })
}

// result is one run of the connector through the discovery runtime.
type result struct {
	outcome  record.Outcome
	err      error
	lines    []record.Line
	requests []observed
	// planted is true if any response of the fake source contained the marker.
	planted bool
	// leaked holds the stream lines that contain the marker.
	leaked []string
	// refused describes the requests the read-only guard refused.
	refused []string
}

func (r result) keys() []string {
	var keys []string
	for _, line := range r.lines {
		if key := dataKey(line); key != "" {
			keys = append(keys, string(line.LineType())+" "+key)
		}
	}
	slices.Sort(keys)
	return keys
}

func (r result) coverage() map[record.Unit]record.Status {
	statuses := map[record.Unit]record.Status{}
	if len(r.lines) == 0 {
		return statuses
	}
	if trailer, ok := r.lines[len(r.lines)-1].(record.Trailer); ok {
		for _, assertion := range trailer.Coverage {
			statuses[assertion.Unit] = assertion.Status
		}
	}
	return statuses
}

func dataKey(line record.Line) string {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Key
	case record.Credential:
		return typed.Key
	case record.SecretEntry:
		return typed.Key
	case record.Relationship:
		return typed.Key
	case record.Usage:
		return typed.Key
	default:
		return ""
	}
}

// runChecked runs the connector like runOnce, and also fails the test if the
// marker reaches the output or the guard refuses a request. Runs with faults or
// a smaller scope need this too. They can write warnings and reasons that a
// clean run never writes, or make the connector try a request that the guard
// refuses.
func runChecked(
	ctx context.Context, t *testing.T, fixture Fixture, fault faultFunc, scope []record.Unit,
) result {
	t.Helper()
	res := runOnce(ctx, t, fixture, fault, scope)
	for _, leak := range leaks(res, nil) {
		t.Errorf("the planted secret value reached the output: %s", leak)
	}
	reportRefused(t, res.refused)
	return res
}

// runOnce runs the connector with the given fault, decoding every line.
func runOnce(
	ctx context.Context, t *testing.T, fixture Fixture, fault faultFunc, scope []record.Unit,
) result {
	t.Helper()
	run := setup(t, fixture, fault)
	var out bytes.Buffer
	outcome, err := discovery.Run(ctx, discovery.Scan{
		Connector: run.connector,
		Config:    maps.Clone(fixture.Config),
		Scope:     scope,
		HTTP:      run.client,
		Out:       &out,
		Version:   "conformance",
	})
	res := result{
		outcome: outcome, err: err, requests: run.recorder.snapshot(),
		planted: run.recorder.sawMarker(), refused: run.refusals.list(),
	}
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(nil, 16<<20)
	for scanner.Scan() {
		line, decodeErr := record.Decode(scanner.Bytes())
		if decodeErr != nil {
			t.Fatalf("the stream has an invalid line: %v\n%s", decodeErr, scanner.Text())
		}
		res.lines = append(res.lines, line)
		if bytes.Contains(scanner.Bytes(), []byte(secretMarker)) {
			res.leaked = append(res.leaked, scanner.Text())
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read the stream: %v", err)
	}
	return res
}

// instrumented is a fresh connector and client that the suite observes.
type instrumented struct {
	connector sdk.Connector
	client    *http.Client
	recorder  *recorder
	refusals  *refusals
}

func setup(t *testing.T, fixture Fixture, fault faultFunc) instrumented {
	t.Helper()
	connector, client := fixture.Setup(t)
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	rec := &recorder{base: base, fault: fault, attempts: map[string]int{}}
	wrapped := *client
	wrapped.Transport = rec
	refused := &refusals{}
	return instrumented{
		connector: watchedConnector{Connector: connector, refusals: refused},
		client:    &wrapped, recorder: rec, refusals: refused,
	}
}

func checkMetadata(t *testing.T, fixture Fixture) {
	connector, _ := fixture.Setup(t)
	if err := connector.Metadata().Validate(); err != nil {
		t.Fatalf("metadata: %v", err)
	}
}

func checkConfiguration(t *testing.T, fixture Fixture) {
	connector, client := fixture.Setup(t)
	if !slices.ContainsFunc(connector.Metadata().Config, func(f sdk.ConfigField) bool {
		return f.Required && f.Default == ""
	}) {
		t.Skip("the connector has no required setting")
	}
	var out bytes.Buffer
	_, err := discovery.Run(context.Background(), discovery.Scan{
		Connector: connector, HTTP: client, Out: &out, Version: "conformance",
	})
	if !errors.Is(err, discovery.ErrInvalidRequest) || out.Len() > 0 {
		t.Errorf("a scan without required settings was not refused: error %v, wrote %d bytes",
			err, out.Len())
	}
}

func checkClean(t *testing.T, clean result) {
	if clean.err != nil {
		t.Fatalf("clean run: %v", clean.err)
	}
	if clean.outcome != record.OutcomeComplete {
		t.Errorf("clean run outcome = %q; the fixture should let every unit complete", clean.outcome)
	}
	if len(clean.keys()) == 0 {
		t.Error("the clean run emitted no data records; the fixture should exercise every unit")
	}
	if len(clean.requests) == 0 {
		t.Error("the clean run made no requests through the fixture's client")
	}
}

func checkStableKeys(t *testing.T, fixture Fixture, clean result) {
	again := runChecked(context.Background(), t, fixture, nil, nil)
	if !slices.Equal(clean.keys(), again.keys()) {
		t.Errorf("two runs over the same fixture produced different keys:\n%v\n%v",
			clean.keys(), again.keys())
	}
}

func checkPredictions(t *testing.T, fixture Fixture) {
	run := setup(t, fixture, nil)
	predictions, err := run.connector.Check(context.Background(),
		sdk.Request{Config: maps.Clone(fixture.Config), HTTP: run.client})
	reportRefused(t, run.refusals.list())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	predicted := countPredictions(t, predictions)
	meta := run.connector.Metadata()
	for _, unit := range meta.Units {
		// A fan-out kind is predicted per instance found, so any number is right.
		if !unit.Fanout && predicted[unit.Instance()] != 1 {
			t.Errorf("Check gave %d predictions for %s, want 1", predicted[unit.Instance()],
				unit.Instance())
		}
	}
	for unit := range predicted {
		if _, ok := meta.UnitKindOf(unit); !ok {
			t.Errorf("Check predicted %s, which the connector does not declare", unit)
		}
	}
}

// countPredictions counts the predictions for each unit, and checks that each
// one has a valid access value.
func countPredictions(t *testing.T, predictions []sdk.Prediction) map[record.Unit]int {
	t.Helper()
	predicted := map[record.Unit]int{}
	valid := []sdk.Access{sdk.AccessSufficient, sdk.AccessInsufficient, sdk.AccessUndetermined}
	for _, prediction := range predictions {
		predicted[prediction.Unit]++
		if !slices.Contains(valid, prediction.Access) {
			t.Errorf("Check predicted %s as %q, want one of %v", prediction.Unit, prediction.Access, valid)
		}
	}
	return predicted
}

// checkReadOnly checks that every request was a GET, a HEAD or a declared
// read-only POST, and that the guard did not refuse any.
func checkReadOnly(t *testing.T, fixture Fixture, clean result) {
	reportRefused(t, clean.refused)
	connector, _ := fixture.Setup(t)
	posts := connector.Metadata().ReadOnlyPosts
	targets := connector.Metadata().ReadOnlyTargets
	for _, request := range clean.requests {
		switch {
		case request.method == http.MethodGet, request.method == http.MethodHead:
		case request.method == http.MethodPost && declaredPost(request.url, posts):
		case request.method == http.MethodPost && slices.Contains(targets, request.target):
		default:
			t.Errorf("the connector sent %s %s; a connector may only read", request.method,
				request.url)
		}
	}
}

func declaredPost(requestURI string, posts []string) bool {
	path, _, _ := strings.Cut(requestURI, "?")
	return slices.ContainsFunc(posts, func(suffix string) bool {
		return strings.HasSuffix(path, suffix)
	})
}

// checkThrottling answers the first request for each URL with 429 and
// "Retry-After: 0". The connector must retry and get the same result as the
// clean run.
func checkThrottling(t *testing.T, fixture Fixture, clean result) {
	throttle := func(r *http.Request, attempt int) *http.Response {
		if attempt > 1 {
			return nil
		}
		response := fakeResponse(r, http.StatusTooManyRequests)
		response.Header.Set("Retry-After", "0")
		return response
	}
	throttled := runChecked(context.Background(), t, fixture, throttle, nil)
	if !slices.Equal(clean.keys(), throttled.keys()) {
		t.Errorf("after throttling, the records differ from the clean run")
	}
	if !maps.Equal(clean.coverage(), throttled.coverage()) {
		t.Errorf("after throttling, coverage = %v, want %v", throttled.coverage(), clean.coverage())
	}
}

// checkFaults runs the connector once for each URL that the clean run
// requested, with every request to that URL failing. Each time, at least one
// unit that was complete must end up incomplete.
func checkFaults(t *testing.T, fixture Fixture, clean result) {
	for _, target := range uniqueURLs(clean.requests) {
		t.Run(target, func(t *testing.T) {
			alwaysFail := func(r *http.Request, _ int) *http.Response {
				if r.URL.RequestURI() != target {
					return nil
				}
				return fakeResponse(r, http.StatusInternalServerError)
			}
			faulted := runChecked(context.Background(), t, fixture, alwaysFail, nil)
			for unit, status := range clean.coverage() {
				if status == record.StatusComplete &&
					faulted.coverage()[unit] != record.StatusComplete {
					return
				}
			}
			t.Errorf("every unit is still complete although %s always failed", target)
		})
	}
}

// checkCancellation cancels the scan as the first request is sent. No request
// may start after that.
func checkCancellation(t *testing.T, fixture Fixture) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	res := runChecked(ctx, t, fixture, func(*http.Request, int) *http.Response {
		once.Do(cancel)
		return nil
	}, nil)
	if res.outcome != record.OutcomeCancelled {
		t.Errorf("outcome = %q, want cancelled", res.outcome)
	}
	if len(res.requests) == 0 {
		t.Fatal("the connector made no request")
	}
	for _, request := range res.requests[1:] {
		if request.afterCancel {
			t.Errorf("a request started after cancellation: %s %s", request.method, request.url)
		}
	}
}

func uniqueURLs(requests []observed) []string {
	var urls []string
	for _, request := range requests {
		if !slices.Contains(urls, request.url) {
			urls = append(urls, request.url)
		}
	}
	return urls
}

// faultFunc returns a response to send instead of the real one, or nil. attempt
// is how many requests have been made to this URL, starting at 1.
type faultFunc func(r *http.Request, attempt int) *http.Response

type observed struct {
	method      string
	url         string
	target      string
	afterCancel bool
}

// recorder is the transport the suite puts in front of the fixture's client.
type recorder struct {
	base  http.RoundTripper
	fault faultFunc

	mu       sync.Mutex
	requests []observed
	attempts map[string]int
	planted  bool
}

func (r *recorder) RoundTrip(request *http.Request) (*http.Response, error) {
	// Requests are identified by path and query, because each fake source has a
	// different host.
	url := request.URL.RequestURI()
	r.mu.Lock()
	r.attempts[url]++
	attempt := r.attempts[url]
	r.requests = append(r.requests, observed{
		method: request.Method, url: url, target: request.Header.Get("X-Amz-Target"),
		afterCancel: request.Context().Err() != nil,
	})
	r.mu.Unlock()
	if r.fault != nil {
		if response := r.fault(request, attempt); response != nil {
			return response, nil
		}
	}
	response, err := r.base.RoundTrip(request)
	if err != nil || response.Body == nil {
		return response, err
	}
	return r.inspect(request, response)
}

// inspect checks whether the body contains the marker, and gives the connector
// an unread copy. If the body cannot be read, the request fails. That is fine,
// because the suite only injects complete responses.
func (r *recorder) inspect(
	request *http.Request, response *http.Response,
) (*http.Response, error) {
	body, err := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return nil, fmt.Errorf("read the response to %s: %w", request.URL.Path, err)
	}
	if bytes.Contains(body, []byte(secretMarker)) {
		r.mu.Lock()
		r.planted = true
		r.mu.Unlock()
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

func (r *recorder) sawMarker() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.planted
}

func (r *recorder) snapshot() []observed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func fakeResponse(request *http.Request, status int) *http.Response {
	body := `{"error":{"code":"conformance_fault","message":"injected by the conformance suite"}}`
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
		ProtoMajor: 1,
		ProtoMinor: 1,
	}
}

// checkScoped scans each unit kind on its own. The scan must succeed and assert
// coverage only for that unit. For a fan-out kind it may assert only its
// discovery unit and its instances.
func checkScoped(t *testing.T, fixture Fixture) {
	connector, _ := fixture.Setup(t)
	meta := connector.Metadata()
	for _, kind := range meta.Units {
		t.Run(string(kind.Instance()), func(t *testing.T) {
			checkScopedKind(t, fixture, meta, kind)
		})
	}
}

// checkScopedKind scans one unit kind on its own, so that coverage from another
// kind cannot make its check pass.
func checkScopedKind(t *testing.T, fixture Fixture, meta sdk.Metadata, kind sdk.UnitKind) {
	unit := kind.Instance()
	res := runChecked(context.Background(), t, fixture, nil, []record.Unit{unit})
	if res.err != nil {
		t.Fatalf("scan scoped to %s: %v", unit, res.err)
	}
	covered := slices.Sorted(maps.Keys(res.coverage()))
	for _, got := range covered {
		if !scopedTo(meta, kind, got) {
			t.Errorf("coverage = %v, want only %s", covered, unit)
		}
	}
	want := unit
	if kind.Fanout {
		want = discoveryOf(meta, kind)
	}
	if !slices.Contains(covered, want) {
		t.Errorf("coverage = %v, want it to include %s", covered, want)
	}
}

// scopedTo reports whether a scan of only this kind may assert unit. For a
// fan-out kind, its discovery unit and its instances are allowed.
func scopedTo(meta sdk.Metadata, kind sdk.UnitKind, unit record.Unit) bool {
	if !kind.Fanout {
		return unit == kind.Instance()
	}
	found, ok := meta.UnitKindOf(unit)
	return unit == discoveryOf(meta, kind) || (ok && found.ID == kind.ID)
}

func discoveryOf(meta sdk.Metadata, kind sdk.UnitKind) record.Unit {
	discovery, ok := meta.DiscoveryOf(kind)
	if !ok {
		return ""
	}
	return discovery.Instance()
}
