package fetch_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"

// failingDial returns a client whose connections all fail with err.
func failingDial(err error) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, err },
	}}
}

// closedAddress is a local address nothing listens on.
func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

// assertionFor fetches rawURL with client and asserts the unit's coverage from
// the result, as a connector does.
func assertionFor(t *testing.T, client *http.Client, rawURL string) record.Assertion {
	t.Helper()
	fetcher := &fetch.Client{HTTP: client, Sleep: func(context.Context, time.Duration) error {
		return nil
	}}
	fetcher.Header = http.Header{"Authorization": {"Bearer " + marker}}
	_, err := fetcher.Get(context.Background(), rawURL, nil)
	if err == nil {
		t.Fatal("Get succeeded, want a failure")
	}
	return fetch.Assertion("secrets/vault", err, 0)
}

func TestUnreachableSourcesNameTheirCause(t *testing.T) {
	tlsServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	// The client refuses the handshake on purpose, so the server's log of it is
	// discarded.
	tlsServer.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsServer.StartTLS()
	t.Cleanup(tlsServer.Close)
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	tests := []struct {
		name   string
		client *http.Client
		url    string
		want   record.Cause
	}{
		{"refused", &http.Client{}, "http://" + closedAddress(t) + "/v1", record.CauseConnectionRefused},
		{
			"host name not found",
			failingDial(&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{
				Err: "no such host", Name: "vault.internal", IsNotFound: true,
			}}),
			"http://vault.internal/v1", record.CauseDNS,
		},
		{"certificate not trusted", &http.Client{}, tlsServer.URL + "/v1", record.CauseTLSUntrusted},
		{"timed out", &http.Client{Timeout: 50 * time.Millisecond}, slow.URL, record.CauseTimeout},
		{
			"another dial failure",
			failingDial(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}),
			"http://10.0.0.1/v1", "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := assertionFor(t, tt.client, tt.url+"?token="+marker)
			want := record.Assertion{
				Unit: "secrets/vault", Status: record.StatusFailed,
				Reason: fetch.ReasonUnreachable, Cause: tt.want,
			}
			if got != want {
				t.Errorf("Assertion = %+v, want %+v", got, want)
			}
			line, err := json.Marshal(record.Coverage{Type: record.TypeCoverage, Assertion: got})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := record.Decode(line); err != nil {
				t.Errorf("the coverage line is not valid: %v", err)
			}
			if strings.Contains(string(line), marker) || strings.Contains(string(line), "127.0.0.1") {
				t.Errorf("the coverage line quotes the request: %s", line)
			}
		})
	}
}

// A source that answered was reached, even if it sent an error, broke the
// connection or never ended the body. A failure of the scanner itself says
// nothing about the source.
func TestOtherFailuresAreNotUnreachable(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	stalled := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(timedOutReader{}),
		}, nil
	})}
	elsewhere := "http://" + closedAddress(t) + "/v1"
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	badLocation := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://[::1")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(badLocation.Close)
	for name, got := range map[string]record.Assertion{
		"server error": assertionFor(t, &http.Client{}, failing.URL),
		"connection reset": assertionFor(t,
			failingDial(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}),
			"http://vault.internal/v1"),
		"body timed out":  assertionFor(t, stalled, "http://vault.internal/v1"),
		"redirect failed": assertionFor(t, &http.Client{}, redirecting.URL+"/v1"),
		"broken redirect": assertionFor(t,
			&http.Client{Transport: fetch.CheckLocations(nil)}, badLocation.URL+"/v1"),
		"scanner out of files": assertionFor(t,
			failingDial(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.EMFILE}),
			"http://vault.internal/v1"),
	} {
		want := record.Assertion{
			Unit: "secrets/vault", Status: record.StatusFailed, Reason: fetch.ReasonProviderError,
		}
		if got != want {
			t.Errorf("%s: Assertion = %+v, want %+v", name, got, want)
		}
	}
}

// A failed sign-in has its own reason, even if the identity provider could not
// be reached. The coverage line must not quote the provider.
func TestSignInFailuresGiveTheirOwnReason(t *testing.T) {
	failing := func(err error) *http.Client {
		return &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			return nil, &fetch.SignInError{Err: err}
		})}
	}
	for name, client := range map[string]*http.Client{
		"credential refused": failing(errors.New("AADSTS7000215: invalid secret " + marker)),
		"provider not found": failing(&net.OpError{Op: "dial", Err: &net.DNSError{
			Err: "no such host " + marker, Name: "login.example.test", IsNotFound: true,
		}}),
	} {
		got := assertionFor(t, client, "http://vault.internal/v1")
		want := record.Assertion{
			Unit: "secrets/vault", Status: record.StatusFailed, Reason: fetch.ReasonSignInFailed,
		}
		if got != want {
			t.Errorf("%s: Assertion = %+v, want %+v", name, got, want)
		}
		line, err := json.Marshal(record.Coverage{Type: record.TypeCoverage, Assertion: got})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(line), marker) {
			t.Errorf("%s: the coverage line quotes the provider: %s", name, line)
		}
	}
	// If a token cannot be renewed partway through, the unit keeps what was
	// already read.
	renewal := fmt.Errorf("list secrets: %w", &fetch.SignInError{Err: errors.New("expired")})
	got := fetch.Assertion("secrets/vault", renewal, 3)
	if got.Status != record.StatusPartial || got.Reason != fetch.ReasonSignInFailed {
		t.Errorf("renewal failed: Assertion = %+v, want partial with sign_in_failed", got)
	}
}

// A cause would send the reader to look at the source, when the problem is the
// proxy.
func TestUnreachableProxyGivesNoCause(t *testing.T) {
	proxy, err := url.Parse("http://" + closedAddress(t))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	got := assertionFor(t, client, "http://vault.internal/v1")
	want := record.Assertion{
		Unit: "secrets/vault", Status: record.StatusFailed, Reason: fetch.ReasonUnreachable,
	}
	if got != want {
		t.Errorf("Assertion = %+v, want %+v", got, want)
	}
}

// timedOutReader is a body whose read runs out of time, like a source that
// stops sending after the headers.
type timedOutReader struct{}

func (timedOutReader) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// Sending a wrong secret again cannot succeed, and can lock the account. A
// failure to reach the identity provider can pass, so it is tried again. The
// refusal changes neither one's coverage.
func TestOnlyARefusedSignInIsNotRetried(t *testing.T) {
	refused := &fetch.RefusedSignInError{Err: errors.New("invalid_client")}
	down := &net.OpError{Op: "dial", Err: &net.DNSError{
		Err: "no such host", Name: "login.example.test", IsNotFound: true,
	}}
	tests := map[string]struct {
		err      error
		attempts int
		reason   string
		cause    record.Cause
	}{
		"refused": {&fetch.SignInError{Err: refused}, 1, fetch.ReasonSignInFailed, ""},
		"provider not found": {
			&fetch.SignInError{Err: down}, 5, fetch.ReasonSignInFailed, "",
		},
		"provider timed out": {
			&fetch.SignInError{Err: os.ErrDeadlineExceeded}, 5, fetch.ReasonSignInFailed, "",
		},
		// The source itself signs in, so these are no SignInError.
		"refused by the source": {refused, 1, fetch.ReasonProviderError, ""},
		"source not found":      {down, 5, fetch.ReasonUnreachable, record.CauseDNS},
		// A refusal with a network error inside is judged like that error.
		"refused, with a cause": {
			&fetch.RefusedSignInError{Err: down}, 1, fetch.ReasonUnreachable, record.CauseDNS,
		},
	}
	for name, test := range tests {
		attempts := 0
		client := &fetch.Client{
			HTTP: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
				attempts++
				return nil, fmt.Errorf("sign in: %w", test.err)
			})},
			Sleep: func(context.Context, time.Duration) error { return nil },
		}
		_, err := client.Get(context.Background(), "https://vault.internal/v1", nil)
		if attempts != test.attempts {
			t.Errorf("%s: %d attempts, want %d", name, attempts, test.attempts)
		}
		got := fetch.Assertion("secrets/vault", err, 0)
		if got.Reason != test.reason || got.Cause != test.cause {
			t.Errorf("%s: Assertion = %+v, want %s %s", name, got, test.reason, test.cause)
		}
		if !errors.Is(err, test.err) {
			t.Errorf("%s: error %v lost the cause", name, err)
		}
	}
}

// A token renewal can be refused in the middle of a listing. What was read does
// not make the unit complete.
func TestARefusedRenewalLeavesTheUnitPartial(t *testing.T) {
	calls := 0
	client := &fetch.Client{
		Sleep: func(context.Context, time.Duration) error { return nil },
		HTTP: &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{
					StatusCode: http.StatusOK, Body: http.NoBody, Request: r,
				}, nil
			}
			return nil, &fetch.SignInError{
				Err: &fetch.RefusedSignInError{Err: errors.New("expired")},
			}
		})},
	}
	if _, err := client.Get(context.Background(), "https://vault.internal/1", nil); err != nil {
		t.Fatalf("first page: %v", err)
	}
	_, err := client.Get(context.Background(), "https://vault.internal/2", nil)
	got := fetch.Assertion("secrets/vault", err, 1)
	want := record.Assertion{
		Unit: "secrets/vault", Status: record.StatusPartial, Reason: fetch.ReasonSignInFailed,
	}
	if got != want || calls != 2 {
		t.Errorf("Assertion = %+v after %d requests, want %+v after 2", got, calls, want)
	}
}
