package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// retryServer answers uploads with the statuses in turn. It repeats the last status for every later
// attempt, and counts the attempts.
func retryServer(t *testing.T, header http.Header, statuses ...int) (*uploader, *atomic.Int32) {
	t.Helper()
	var attempts atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(attempts.Add(1))
		_, _ = io.Copy(io.Discard, r.Body)
		status := statuses[min(n, len(statuses))-1]
		for name, values := range header {
			w.Header()[name] = values
		}
		w.WriteHeader(status)
		if status == http.StatusCreated {
			_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
		}
	}))
	t.Cleanup(api.Close)
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	return up, &attempts
}

// recordWaits replaces the uploader's sleep with one that records each wait.
func recordWaits(up *uploader) *[]time.Duration {
	var waits []time.Duration
	up.wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return &waits
}

// A busy control plane is tried again after 1 s and then 2 s, or after its Retry-After. The upload
// succeeds once it answers.
func TestUploadRetriesABusyControlPlane(t *testing.T) {
	tests := []struct {
		name      string
		header    http.Header
		statuses  []int
		wantWaits []time.Duration
	}{
		{"doubling backoff", nil, []int{503, 429, 201}, []time.Duration{time.Second, 2 * time.Second}},
		{
			"retry-after",
			http.Header{"Retry-After": {"7"}},
			[]int{429, 201},
			[]time.Duration{7 * time.Second},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up, attempts := retryServer(t, tt.header, tt.statuses...)
			waits := recordWaits(up)
			var notes []string
			run, err := up.upload(t.Context(), fakeSourceID, openedScan(t, headerFile(t)), false,
				func(text string) { notes = append(notes, text) })
			if err != nil || run.State != "complete" {
				t.Fatalf("upload = %+v, %v", run, err)
			}
			if got := int(attempts.Load()); got != len(tt.statuses) {
				t.Errorf("attempts = %d, want %d", got, len(tt.statuses))
			}
			if fmt.Sprint(*waits) != fmt.Sprint(tt.wantWaits) {
				t.Errorf("waits = %v, want %v", *waits, tt.wantWaits)
			}
			if len(notes) != len(tt.wantWaits) || !strings.Contains(notes[0], "retry 1 of 3") {
				t.Errorf("notes = %q", notes)
			}
		})
	}
}

// An upload is retried three times at most, and then the refusal is reported. A refusal that
// another attempt cannot fix is not retried.
func TestUploadRetriesAtMostThreeTimes(t *testing.T) {
	tests := []struct {
		status, wantAttempts int
	}{
		{http.StatusServiceUnavailable, 4},
		{http.StatusBadRequest, 1},
		{http.StatusUnauthorized, 1},
		{http.StatusInternalServerError, 1},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			up, attempts := retryServer(t, nil, tt.status)
			recordWaits(up)
			_, err := up.upload(t.Context(), fakeSourceID, openedScan(t, headerFile(t)),
				false, func(string) {})
			refused, ok := errors.AsType[apiError](err)
			if !ok || refused.status != tt.status {
				t.Fatalf("err = %v, want the %d refusal", err, tt.status)
			}
			if got := int(attempts.Load()); got != tt.wantAttempts {
				t.Errorf("attempts = %d, want %d", got, tt.wantAttempts)
			}
		})
	}
}

func TestUploadStopsRetryingWhenCancelled(t *testing.T) {
	up, attempts := retryServer(t, nil, http.StatusServiceUnavailable)
	ctx, cancel := context.WithCancel(t.Context())
	up.wait = func(ctx context.Context, d time.Duration) error {
		cancel()
		return sleep(ctx, d)
	}
	_, err := up.upload(ctx, fakeSourceID, openedScan(t, headerFile(t)), false, func(string) {})
	if !errors.Is(err, context.Canceled) || attempts.Load() != 1 {
		t.Errorf("err = %v after %d attempts, want cancelled after one", err, attempts.Load())
	}
}

func TestRetryable(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"connection reset", t.Context(), &net.OpError{Op: "read", Err: errors.New("reset")}, true},
		{"cut short", t.Context(), fmt.Errorf("read: %w", io.ErrUnexpectedEOF), true},
		{"temporary DNS", t.Context(), &net.DNSError{IsTemporary: true}, true},
		{"unknown host", t.Context(), &net.DNSError{IsNotFound: true}, false},
		{"stalled", t.Context(), limitError{cause: errStalled, text: "x"}, true},
		{"no answer", t.Context(), limitError{cause: errNoAnswer, text: "x"}, false},
		{"handshake timeout", t.Context(), fmt.Errorf("get: %w", timeoutError{}), true},
		{"rate limited", t.Context(), apiError{status: http.StatusTooManyRequests}, true},
		{"not found", t.Context(), apiError{status: http.StatusNotFound}, false},
		{"cancelled", cancelled, apiError{status: http.StatusServiceUnavailable}, false},
		{"nothing failed", t.Context(), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryable(tt.ctx, tt.err); got != tt.want {
				t.Errorf("retryable = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	tests := []struct {
		name string
		n    int
		err  error
		want time.Duration
	}{
		{"first", 1, nil, time.Second},
		{"third", 3, nil, 4 * time.Second},
		{"capped", 10, nil, maxBackoff},
		{"retry-after", 1, apiError{retryAfter: 5 * time.Second}, 5 * time.Second},
		{"retry-after capped", 1, apiError{retryAfter: time.Hour}, maxBackoff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := backoff(tt.n, tt.err); got != tt.want {
				t.Errorf("backoff = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		header string
		want   time.Duration
	}{
		{"", 0},
		{"12", 12 * time.Second},
		{"0", 0},
		{"-3", 0},
		{"soon", 0},
		{now.Add(20 * time.Second).Format(http.TimeFormat), 20 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
	}
	for _, tt := range tests {
		if got := retryAfter(tt.header, now); got != tt.want {
			t.Errorf("retryAfter(%q) = %s, want %s", tt.header, got, tt.want)
		}
	}
}

// An upload sent in full is not sent again when the answer is lost or a proxy fails, because the
// run may be stored. A 429 or 503 answer means that it was not taken.
func TestUploadSentInFullIsNotRetried(t *testing.T) {
	tests := []struct {
		status, wantAttempts int
		wantUnconfirmed      bool
	}{
		{http.StatusBadGateway, 1, true},
		{http.StatusGatewayTimeout, 1, true},
		{http.StatusServiceUnavailable, 4, false},
		{http.StatusTooManyRequests, 4, false},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			up, attempts := retryServer(t, nil, tt.status)
			recordWaits(up)
			_, err := up.upload(t.Context(), fakeSourceID, openedScan(t, headerFile(t)),
				false, func(string) {})
			if got := int(attempts.Load()); got != tt.wantAttempts {
				t.Errorf("attempts = %d, want %d", got, tt.wantAttempts)
			}
			if got := strings.Contains(fmt.Sprint(err), "may be stored"); got != tt.wantUnconfirmed {
				t.Errorf("err = %v; want the run named as maybe stored: %v", err, tt.wantUnconfirmed)
			}
		})
	}
}

// A restarting control plane can close the connection without an answer, so that is tried again.
func TestListingRetriesAClosedConnection(t *testing.T) {
	var attempts atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		fakeSources(w, r)
	}))
	t.Cleanup(api.Close)
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	recordWaits(up)
	sources, err := up.listSources(t.Context(), func(string) {})
	if err != nil || len(sources) != 1 || attempts.Load() != 2 {
		t.Errorf("sources = %v, %v after %d attempts", sources, err, attempts.Load())
	}
}

// Each ping that the control plane takes counts a try of every open scan request, so a ping it may
// have taken is not sent again. A 429 or 503 is retried.
func TestPingIsRetriedOnlyWhenNotTaken(t *testing.T) {
	tests := []struct {
		status, wantAttempts int
	}{
		{http.StatusBadGateway, 1},
		{http.StatusGatewayTimeout, 1},
		{http.StatusServiceUnavailable, 4},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			up, attempts := retryServer(t, nil, tt.status)
			recordWaits(up)
			_, err := up.ping(t.Context(), pingReport{}, func(string) {})
			if err == nil || int(attempts.Load()) != tt.wantAttempts {
				t.Errorf("err %v after %d attempts, want %d", err, attempts.Load(), tt.wantAttempts)
			}
		})
	}
}

// Listing the sources changes nothing, so a listing that passes its call limit is tried again.
func TestListingRetriesAStalledCall(t *testing.T) {
	var attempts atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		fakeSources(w, r)
	}))
	t.Cleanup(api.Close)
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	up.limits = testLimits
	recordWaits(up)
	sources, err := up.listSources(t.Context(), func(string) {})
	if err != nil || len(sources) != 1 || attempts.Load() != 2 {
		t.Errorf("sources = %v, %v after %d attempts", sources, err, attempts.Load())
	}
}

// A busy answer with a body that never ends is still retried after the call limit. It does not wait
// for the upload's answer limit.
func TestABusyAnswerWithAnEndlessBodyIsRetried(t *testing.T) {
	var attempts atomic.Int32
	release := make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "busy")
			w.(http.Flusher).Flush()
			<-release
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id": "r", "state": "complete"}`)
	}))
	t.Cleanup(api.Close)
	t.Cleanup(func() { close(release) })
	up, err := newUploader(api.URL, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	up.limits = testLimits
	recordWaits(up)
	start := time.Now()
	run, err := up.upload(t.Context(), fakeSourceID, openedScan(t, headerFile(t)),
		false, func(string) {})
	if err != nil || run.State != "complete" || time.Since(start) > 5*testLimits.call {
		t.Errorf("run %+v, %v after %s", run, err, time.Since(start))
	}
}

// A 400 for an upload that the control plane read in full, such as for a stale scan, means that
// nothing was stored. The error must not say that the run may be stored.
func TestADefiniteRefusalIsNotUnsure(t *testing.T) {
	up, _ := retryServer(t, nil, http.StatusBadRequest)
	recordWaits(up)
	_, err := up.upload(t.Context(), fakeSourceID, openedScan(t, headerFile(t)),
		false, func(string) {})
	if err == nil || strings.Contains(err.Error(), "may be stored") {
		t.Errorf("err = %v, want a plain refusal", err)
	}
}

// A ping is retried if it cannot have reached the control plane, or if the answer was 429 or 503.
// It is not retried after a reset once it was sent, or for a host name that does not exist.
func TestRetryablePing(t *testing.T) {
	dial := func(inner error) error {
		return fmt.Errorf("post: %w", &net.OpError{Op: "dial", Err: inner})
	}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"busy", apiError{status: http.StatusServiceUnavailable}, true},
		{"rate limited", apiError{status: http.StatusTooManyRequests}, true},
		{"proxy error", apiError{status: http.StatusBadGateway}, false},
		{"refused connection", dial(errors.New("connection refused")), true},
		{"proxy down", &net.OpError{
			Op:  "proxyconnect",
			Err: &net.OpError{Op: "dial", Err: errors.New("refused")},
		}, true},
		{"reset after sending", &net.OpError{Op: "read", Err: errors.New("reset")}, false},
		{"temporary lookup failure", dial(&net.DNSError{IsTemporary: true}), true},
		{"no such host", dial(&net.DNSError{IsNotFound: true}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryablePing(t.Context(), tt.err); got != tt.want {
				t.Errorf("retryablePing = %v, want %v", got, tt.want)
			}
		})
	}
}

// After a full upload, only an answer that says what the control plane did is certain. A server
// error can come after the run was stored.
func TestUnsure(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{apiError{status: http.StatusBadRequest}, false},
		{apiError{status: http.StatusServiceUnavailable}, false},
		{apiError{status: http.StatusTooManyRequests}, false},
		{apiError{status: http.StatusInternalServerError}, true},
		{apiError{status: http.StatusBadGateway}, true},
		{io.ErrUnexpectedEOF, true},
	}
	for _, tt := range tests {
		if got := unsure(tt.err); got != tt.want {
			t.Errorf("unsure(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

// An answer that arrived is kept even when a limit passed while reading it.
func TestUploadErrorKeepsAnAnswer(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errStalled)
	refused := apiError{status: http.StatusRequestEntityTooLarge, text: "too large"}
	err := uploadError(ctx, refused, "https://ilune.example", testLimits)
	if got, ok := errors.AsType[apiError](err); !ok || got.status != refused.status {
		t.Errorf("uploadError = %v, want the 413", err)
	}
}

// timeoutError is a timeout with no *net.OpError, as net/http's TLS handshake
// timeout is.
type timeoutError struct{}

func (timeoutError) Error() string   { return "net/http: TLS handshake timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
