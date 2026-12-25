package fetch_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// newClient starts a server for handler. The client records each wait instead
// of sleeping.
func newClient(t *testing.T, handler http.HandlerFunc) (*fetch.Client, string, *[]time.Duration) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	var waits []time.Duration
	client := &fetch.Client{
		HTTP: server.Client(),
		Sleep: func(_ context.Context, wait time.Duration) error {
			waits = append(waits, wait)
			return nil
		},
		Header: http.Header{"X-Api-Version": {"7"}},
	}
	return client, server.URL, &waits
}

func TestGetDecodesOnlyDeclaredFields(t *testing.T) {
	client, base, _ := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Version") != "7" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("headers = %v", r.Header)
		}
		w.Header().Set("Link", "next")
		_, _ = w.Write([]byte(`{"name":"db","value":"SECRET-VALUE-MUST-NEVER-APPEAR"}`))
	})
	var out struct {
		Name string `json:"name"`
	}
	header, err := client.Get(context.Background(), base+"/items", &out)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if out.Name != "db" || header.Get("Link") != "next" {
		t.Errorf("out = %+v, header = %v", out, header)
	}
}

func TestGetWithoutATargetChecksOnlyTheStatus(t *testing.T) {
	client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"value":"SECRET-VALUE-MUST-NEVER-APPEAR"}]`))
	})
	if _, err := client.Get(context.Background(), base+"/items", nil); err != nil {
		t.Errorf("Get with a nil target: %v", err)
	}
}

func TestGetRetriesThrottlingThenSucceeds(t *testing.T) {
	calls := 0
	client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if calls == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	var out struct{}
	if _, err := client.Get(context.Background(), base, &out); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(*waits) != 2 || (*waits)[0] != 7*time.Second {
		t.Fatalf("waits = %v, want 7s as asked, then Ilune's own backoff", *waits)
	}
	if own := (*waits)[1]; own < time.Second || own > 2*time.Second {
		t.Errorf("own backoff = %s, want between 1s and 2s", own)
	}
}

func TestOwnBackoffIsJitteredWithinBounds(t *testing.T) {
	client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	seen := map[time.Duration]bool{}
	for range 20 {
		*waits = nil
		var out struct{}
		_, _ = client.Get(context.Background(), base, &out)
		for i, wait := range *waits {
			ceiling := min(time.Second<<i, time.Minute)
			if wait < ceiling/2 || wait > ceiling {
				t.Fatalf("wait %d = %s, want between %s and %s", i+1, wait, ceiling/2, ceiling)
			}
			seen[wait] = true
		}
	}
	if len(seen) < 10 {
		t.Errorf("only %d distinct waits in 20 scans; the backoff is not jittered", len(seen))
	}
}

func TestProviderRetryAfterIsNeverShortened(t *testing.T) {
	client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var out struct{}
	_, err := client.Get(context.Background(), base, &out)
	if fetch.Reason(err) != fetch.ReasonThrottled || len(*waits) != 4 {
		t.Fatalf("reason %s after %d waits, want throttled after 4", fetch.Reason(err), len(*waits))
	}
	for i, wait := range *waits {
		if wait != 45*time.Second {
			t.Fatalf("wait %d = %s, want exactly the 45s the provider asked for", i+1, wait)
		}
	}
}

func TestGetFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantErr   string
		wantCalls int
	}{
		{"forbidden is not retried", http.StatusForbidden, "", "HTTP 403", 1},
		{"not found is not retried", http.StatusNotFound, "", "HTTP 404", 1},
		{"throttling runs out", http.StatusTooManyRequests, "", "HTTP 429", 5},
		{"server error runs out", http.StatusBadGateway, "", "HTTP 502", 5},
		{"malformed JSON", http.StatusOK, "{", "decode response", 1},
		{
			"oversized body", http.StatusOK, strings.Repeat(" ", fetch.MaxResponseBytes+1),
			"exceeds", 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			var out map[string]any
			_, err := client.Get(context.Background(), base+"/x?$skiptoken=PAGE-TOKEN", &out)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "PAGE-TOKEN") {
				t.Errorf("error %q repeats the query string", err)
			}
			if calls != tt.wantCalls {
				t.Errorf("calls = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}

func TestGetStopsWhenCancelled(t *testing.T) {
	client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	ctx, cancel := context.WithCancel(context.Background())
	client.Sleep = func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	var out struct{}
	if _, err := client.Get(ctx, base, &out); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestGetReportsUnreachableHostsWithoutTheQuery(t *testing.T) {
	client := &fetch.Client{
		HTTP:  &http.Client{},
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	var out struct{}
	_, err := client.Get(context.Background(), "http://127.0.0.1:1/x?token=PAGE-TOKEN", &out)
	if err == nil || strings.Contains(err.Error(), "PAGE-TOKEN") {
		t.Errorf("error = %v, want a connection error without the query", err)
	}
}

func TestAssertion(t *testing.T) {
	unit := record.Unit("secrets/sub")
	forbidden := &fetch.StatusError{Status: http.StatusForbidden, Path: "p"}
	throttled := &fetch.StatusError{Status: http.StatusTooManyRequests, Path: "p"}
	tests := []struct {
		name    string
		err     error
		emitted int
		want    record.Assertion
	}{
		{"success", nil, 0, record.Assertion{Unit: unit, Status: record.StatusComplete}},
		{
			"refused before any record", forbidden, 0,
			record.Assertion{Unit: unit, Status: record.StatusSkipped, Reason: "permission_missing"},
		},
		{
			"refused after records", forbidden, 3,
			record.Assertion{Unit: unit, Status: record.StatusPartial, Reason: "permission_missing"},
		},
		{
			"throttled", throttled, 0,
			record.Assertion{Unit: unit, Status: record.StatusFailed, Reason: "throttled"},
		},
		{
			"other error", errors.New("boom"), 0,
			record.Assertion{Unit: unit, Status: record.StatusFailed, Reason: "provider_error"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fetch.Assertion(unit, tt.err, tt.emitted); got != tt.want {
				t.Errorf("Assertion = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestGitHubRateLimitIsThrottling(t *testing.T) {
	calls := 0
	reset := time.Now().Add(30 * time.Second).Unix()
	client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
		w.WriteHeader(http.StatusForbidden)
	})
	var out struct{}
	_, err := client.Get(context.Background(), base, &out)
	if fetch.Reason(err) != fetch.ReasonThrottled || calls != 5 {
		t.Fatalf("reason = %s after %d calls, want throttled after 5", fetch.Reason(err), calls)
	}
	if first := (*waits)[0]; first < 20*time.Second || first > 31*time.Second {
		t.Errorf("first wait = %s, want about 30s, until the reset", first)
	}
}

// GitHub's secondary rate limit answers 403 with Retry-After and no
// X-RateLimit-Remaining: 0.
func TestGitHubSecondaryRateLimitIsThrottling(t *testing.T) {
	calls := 0
	client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusForbidden)
	})
	var out struct{}
	_, err := client.Get(context.Background(), base, &out)
	if fetch.Reason(err) != fetch.ReasonThrottled || calls != 5 {
		t.Fatalf("reason = %s after %d calls, want throttled after 5", fetch.Reason(err), calls)
	}
	if first := (*waits)[0]; first != 30*time.Second {
		t.Errorf("first wait = %s, want the 30s GitHub asked for", first)
	}
}

func TestSecondaryRateLimitThenSuccess(t *testing.T) {
	calls := 0
	client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	var out struct{}
	if _, err := client.Get(context.Background(), base, &out); err != nil {
		t.Fatalf("Get after a secondary rate limit: %v", err)
	}
}

func TestGetStopsWhenAskedToWaitLongerThanItMay(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
	}{
		{"Retry-After", http.StatusTooManyRequests, http.Header{"Retry-After": {"3600"}}},
		{"rate-limit reset", http.StatusForbidden, http.Header{
			"X-Ratelimit-Remaining": {"0"},
			"X-Ratelimit-Reset":     {strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				for name, values := range tt.header {
					w.Header()[name] = values
				}
				w.WriteHeader(tt.status)
			})
			var out struct{}
			_, err := client.Get(context.Background(), base, &out)
			if fetch.Reason(err) != fetch.ReasonThrottled {
				t.Errorf("reason = %s, want throttled", fetch.Reason(err))
			}
			if calls != 1 || len(*waits) != 0 {
				t.Errorf("%d calls and waits %v; want one call and no early retry", calls, *waits)
			}
		})
	}
}

func TestForbiddenWithRateLimitLeftIsAPermissionProblem(t *testing.T) {
	client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "4999")
		w.WriteHeader(http.StatusForbidden)
	})
	var out struct{}
	_, err := client.Get(context.Background(), base, &out)
	if fetch.Reason(err) != fetch.ReasonPermissionMissing {
		t.Errorf("reason = %s, want permission_missing", fetch.Reason(err))
	}
}

func TestPostResendsTheBodyOnEveryAttempt(t *testing.T) {
	var bodies []string
	client, base, _ := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.Method+" "+r.Header.Get("X-Amz-Target")+" "+string(data))
		if len(bodies) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	var out struct {
		OK bool `json:"ok"`
	}
	header := http.Header{"X-Amz-Target": {"svc.List"}}
	if _, err := client.Post(context.Background(), base, header, []byte(`{"n":1}`), &out); err != nil {
		t.Fatalf("Post: %v", err)
	}
	want := `POST svc.List {"n":1}`
	if len(bodies) != 2 || bodies[0] != want || bodies[1] != want || !out.OK {
		t.Errorf("requests = %q, want two identical POSTs", bodies)
	}
}

func TestClassifyMapsProviderErrors(t *testing.T) {
	for errorType, want := range map[string]string{
		"AccessDeniedException": fetch.ReasonPermissionMissing,
		"ThrottlingException":   fetch.ReasonThrottled,
		"InvalidParameter":      fetch.ReasonProviderError,
	} {
		calls := 0
		client, base, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"` + errorType + `"}`))
		})
		client.Classify = func(status int, body []byte) int {
			switch {
			case strings.Contains(string(body), "AccessDenied"):
				return http.StatusForbidden
			case strings.Contains(string(body), "Throttling"):
				return http.StatusTooManyRequests
			default:
				return status
			}
		}
		var out struct{}
		_, err := client.Post(context.Background(), base, nil, []byte(`{}`), &out)
		if got := fetch.Reason(err); got != want {
			t.Errorf("%s: reason = %s, want %s", errorType, got, want)
		}
		if errorType == "ThrottlingException" && calls != 5 {
			t.Errorf("throttling was tried %d times, want 5", calls)
		}
	}
}

func TestUnbuildableRequestsAreReportedWithoutTheQuery(t *testing.T) {
	client := &fetch.Client{HTTP: &http.Client{}}
	var out struct{}
	_, err := client.Get(context.Background(), "https://host.example/%zz?token=PAGE-TOKEN", &out)
	if err == nil || strings.Contains(err.Error(), "PAGE-TOKEN") {
		t.Errorf("error = %v, want one without the query", err)
	}
}

// RFC 9110 lets Retry-After be an HTTP date as well as seconds.
func TestRetryAfterAsAnHTTPDate(t *testing.T) {
	tests := []struct {
		name     string
		value    func() string
		min, max time.Duration
	}{
		{"in 20 seconds", func() string {
			return time.Now().Add(20 * time.Second).UTC().Format(http.TimeFormat)
		}, 18 * time.Second, 21 * time.Second},
		{"in the past", func() string {
			return time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
		}, 0, 0},
		{"not a date", func() string { return "soon" }, 500 * time.Millisecond, time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			client, base, waits := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				if calls == 1 {
					w.Header().Set("Retry-After", tt.value())
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = w.Write([]byte(`{}`))
			})
			var out struct{}
			if _, err := client.Get(context.Background(), base, &out); err != nil {
				t.Fatalf("Get: %v", err)
			}
			if wait := (*waits)[0]; wait < tt.min || wait > tt.max {
				t.Errorf("wait = %s, want between %s and %s", wait, tt.min, tt.max)
			}
		})
	}
}
