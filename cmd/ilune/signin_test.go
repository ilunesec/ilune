package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// probeConnector checks access by reading two areas over HTTP, as a real
// connector does.
type probeConnector struct{ fakeConnector }

func (probeConnector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	var predictions []sdk.Prediction
	for _, area := range []string{"apps", "activity"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"https://source.example/"+area, nil)
		if err != nil {
			return nil, err
		}
		prediction := sdk.Prediction{Access: sdk.AccessUndetermined}
		if response, err := req.HTTP.Do(request); err == nil {
			_ = response.Body.Close()
			switch response.StatusCode {
			case http.StatusOK:
				prediction.Access = sdk.AccessSufficient
			case http.StatusForbidden:
				prediction.Access = sdk.AccessInsufficient
			}
		}
		predictions = append(predictions, prediction)
	}
	return predictions, nil
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// answers is a source that answers its areas apps and activity with these, in
// turn. A status answers, and an error fails the request.
func answers(apps, activity any) roundTripper {
	return func(r *http.Request) (*http.Response, error) {
		answer := apps
		if r.URL.Path == "/activity" {
			answer = activity
		}
		if err, failed := answer.(error); failed {
			return nil, err
		}
		status, _ := answer.(int)
		return &http.Response{
			StatusCode: status, Header: http.Header{}, Request: r,
			Body: io.NopCloser(strings.NewReader(`{"error":"SECRET-VALUE-MUST-NEVER-APPEAR"}`)),
		}, nil
	}
}

// probeSources writes a configuration with one source per key, each with the
// transport of that key, or one that cannot be set up if it has none.
func probeSources(t *testing.T, address string, sources map[string]roundTripper) string {
	t.Helper()
	keys := slices.Sorted(maps.Keys(sources))
	useFake(t, completeScan())
	config := pingConfig(t, address, keys...)
	connectors["fake"] = func() sdk.Connector { return probeConnector{} }
	newClient = func(source scanconfig.Source, _ sdk.SignIn) (*http.Client, error) {
		if sources[source.Key] == nil {
			return nil, errors.New("environment variable SECRET-VALUE-MUST-NEVER-APPEAR is not set")
		}
		return &http.Client{Transport: sources[source.Key]}, nil
	}
	t.Setenv("ILUNE_TEST_PING_TOKEN", "t")
	return config
}

// signInPlane records the sign-in results of the pings it gets. An older one
// refuses the field, as a control plane that does not know it does.
type signInPlane struct {
	older   bool
	mu      sync.Mutex
	results map[string]string
	pings   int
}

func (p *signInPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var sent struct {
		Sources []struct {
			Name   string
			SignIn *struct{ Result string } `json:"sign_in"`
		}
	}
	_ = json.Unmarshal(body, &sent)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pings++
	for _, source := range sent.Sources {
		if source.SignIn == nil {
			continue
		}
		if p.older {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"title":"Bad Request","detail":"can't decode JSON body: `+
				`json: unknown field \"sign_in\""}`)
			return
		}
		p.results[source.Name] = source.SignIn.Result
	}
	_, _ = io.WriteString(w, `{"scanner":"ci","configured":[],"not_allowed":[],`+
		`"not_detected":[],"scan_requests":[]}`)
}

func startSignInPlane(t *testing.T, older bool) (*signInPlane, string) {
	t.Helper()
	plane := &signInPlane{older: older, results: map[string]string{}}
	api := httptest.NewServer(plane)
	t.Cleanup(api.Close)
	return plane, api.URL
}

// ilune ping reports a sign-in result only where the check proves one.
func TestPingReportsEachSignIn(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	noToken := &fetch.SignInError{Err: errors.New("SECRET-VALUE-MUST-NEVER-APPEAR")}
	plane, address := startSignInPlane(t, false)
	config := probeSources(t, address, map[string]roundTripper{
		"read":            answers(200, 200),
		"read-one":        answers(200, 401),
		"refused":         answers(401, 401),
		"no-token":        answers(noToken, noToken),
		"down":            answers(refused, refused),
		"not-set-up":      nil,
		"forbidden":       answers(403, 403),
		"mixed":           answers(401, 403),
		"broken":          answers(500, 500),
		"refused-or-down": answers(401, refused),
		"nothing-read":    answers(204, 204), // signed in perhaps, but no area was read
	})
	_, stdout, stderr := runCommand(t, t.Context(), "ping", "-c", config)
	want := map[string]string{
		"read": "signed_in", "read-one": "signed_in", "refused": "sign_in_failed",
		"no-token": "sign_in_failed", "down": "unreachable", "not-set-up": "setup_failed",
	}
	if !maps.Equal(plane.results, want) {
		t.Errorf("results = %v, want %v\n%s%s", plane.results, want, stdout, stderr)
	}
}

// A request that ilune itself refuses never reached the source, so it proves
// nothing about it: not even that the source is unreachable.
func TestARefusedRequestSaysNothingAboutTheSource(t *testing.T) {
	plane, address := startSignInPlane(t, false)
	reached := func(*http.Request) (*http.Response, error) {
		t.Error("a refused request was sent")
		return nil, errors.New("sent")
	}
	config := probeSources(t, address, map[string]roundTripper{"other-host": reached})
	// The client that ilune builds for a source, whose hosts setting is another one.
	newClient = func(source scanconfig.Source, _ sdk.SignIn) (*http.Client, error) {
		source.Hosts = []string{"elsewhere.example"}
		return source.Client(noSigner{}, roundTripper(reached)), nil
	}
	_, stdout, stderr := runCommand(t, t.Context(), "ping", "-c", config)
	if len(plane.results) != 0 || plane.pings != 1 {
		t.Errorf("results = %v, want none: %s%s", plane.results, stdout, stderr)
	}
}

type noSigner struct{}

func (noSigner) Sign(*http.Request) error { return nil }

// Against an older control plane, ilune ping still checks in, and says why the
// sign-in results were not sent.
func TestPingWorksWithAnOlderControlPlane(t *testing.T) {
	plane, address := startSignInPlane(t, true)
	config := probeSources(t, address, map[string]roundTripper{"read": answers(200, 200)})
	code, stdout, stderr := runCommand(t, t.Context(), "ping", "-c", config)
	if code != cli.ExitOK || plane.pings != 2 ||
		!strings.Contains(stdout, "Reported to Ilune as scanner ci") ||
		!strings.Contains(stderr, "upgrade ilune-server") {
		t.Errorf("exit %d after %d pings: %s%s", code, plane.pings, stdout, stderr)
	}
}

// largeConnector takes longer than any sign-in test to check, like a source with
// very many areas, and can test its sign-in with one request.
type largeConnector struct{ probeConnector }

func (largeConnector) Check(ctx context.Context, _ sdk.Request) ([]sdk.Prediction, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (c largeConnector) CheckSignIn(
	ctx context.Context, req sdk.Request,
) ([]sdk.Prediction, error) {
	return c.probeConnector.Check(ctx, req)
}

func TestSignInTestDoesNotWaitForAFullCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := probeSources(t, "https://ilune.example.test",
			map[string]roundTripper{"big": answers(200, 200)})
		connectors["fake"] = func() sdk.Connector { return largeConnector{} }
		file, err := loadConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		got := testSignIn(t.Context(), file.Sources["big"])
		if got.result != signedIn || time.Since(start) != 0 {
			t.Errorf("result %q after %s, want %q at once", got.result, time.Since(start), signedIn)
		}
	})
}

// A full Azure check asks every vault, so ilune run must not use it to test a
// sign-in.
func TestAzureCanTestItsSignInAlone(t *testing.T) {
	if _, ok := connectors["azure"]().(signInChecker); !ok {
		t.Error("the Azure connector has no CheckSignIn")
	}
}
