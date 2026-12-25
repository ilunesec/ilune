package conformance

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func TestRecorderNotesThePlantedMarker(t *testing.T) {
	for name, body := range map[string]string{
		"planted":     `{"value":"` + secretMarker + `"}`,
		"not planted": `{"value":"metadata only"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			t.Cleanup(server.Close)
			rec := &recorder{base: server.Client().Transport, attempts: map[string]int{}}
			client := &http.Client{Transport: rec}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
				server.URL+"/secrets", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			got, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(got) != body {
				t.Errorf("the connector read %q (error %v), want the whole body %q", got, err, body)
			}
			if want := name == "planted"; rec.sawMarker() != want {
				t.Errorf("sawMarker = %v, want %v", rec.sawMarker(), want)
			}
		})
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (failingBody) Close() error             { return nil }

type failingTransport struct{}

func (failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: failingBody{}, Request: r}, nil
}

func TestRecorderReportsABodyReadError(t *testing.T) {
	rec := &recorder{base: failingTransport{}, attempts: map[string]int{}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://source.example.test/secrets", nil)
	response, err := rec.RoundTrip(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "/secrets") {
		t.Fatalf("RoundTrip = %v, %v; want an error naming the request", response, err)
	}
}

func TestLeaksNamesEachPlace(t *testing.T) {
	clean := result{
		leaked: []string{`{"type":"warning","message":"` + secretMarker + `"}`},
		err:    errors.New("decode " + secretMarker),
	}
	predictions := []sdk.Prediction{
		{Unit: "secrets/a", Detail: "missing " + secretMarker},
		{Unit: "secrets/b", Detail: "missing secrets/list"},
		{Unit: "vault/" + secretMarker, Detail: "missing vault/list"},
	}
	found := leaks(clean, predictions)
	want := []string{
		"stream line", "scan error", "prediction for secrets/a", "prediction for vault/" + secretMarker,
	}
	if len(found) != len(want) {
		t.Fatalf("leaks = %q, want %d entries", found, len(want))
	}
	for i, prefix := range want {
		if !strings.HasPrefix(found[i], prefix) {
			t.Errorf("leaks[%d] = %q, want it to start with %q", i, found[i], prefix)
		}
	}
}

func TestLeaksIsEmptyForACleanRun(t *testing.T) {
	predictions := []sdk.Prediction{{Unit: "secrets/a", Detail: "missing secrets/list"}}
	if found := leaks(result{err: errors.New("throttled")}, predictions); len(found) != 0 {
		t.Errorf("leaks = %q, want none", found)
	}
}

func TestUnplantedAsksForTheMarker(t *testing.T) {
	if got := unplanted(false); !strings.Contains(got, "Plant it") {
		t.Errorf("unplanted with no marker = %q, want the planting guidance", got)
	}
	if got := unplanted(true); got != "" {
		t.Errorf("unplanted with a marker = %q, want none", got)
	}
}

// echo copies the fake source's whole response into a warning, as a connector
// that leaks a value would.
type echo struct{ url string }

func (echo) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID: "echo", DisplayName: "Echo", Version: "1", Namespaces: []string{"echo"},
		SignIn: sdk.SignIn{AuthMethods: []string{"echo"}},
		Units: []sdk.UnitKind{{
			ID: "items", SubScope: "source", Required: true,
			Produces: []record.Type{record.TypeSecretEntry},
		}},
	}
}

func (echo) Check(context.Context, sdk.Request) ([]sdk.Prediction, error) {
	return []sdk.Prediction{{Unit: "items/source", Access: sdk.AccessSufficient}}, nil
}

func (e echo) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, e.url, nil)
	if err != nil {
		return err
	}
	response, err := req.HTTP.Do(request)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return err
	}
	if err := emit.Warn(record.Warning{Code: "echo", Message: string(body), Count: 1}); err != nil {
		return err
	}
	return emit.Coverage(record.Assertion{Unit: "items/source", Status: record.StatusComplete})
}

func echoFixture(t *testing.T, body string) Fixture {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return echo{url: server.URL}, server.Client()
		},
	}
}

func TestRunOnceRecordsALeakedLine(t *testing.T) {
	res := runOnce(t.Context(), t, echoFixture(t, "value "+secretMarker), nil, nil)
	if res.err != nil {
		t.Fatalf("run: %v", res.err)
	}
	if !res.planted || len(res.leaked) != 1 || !strings.Contains(res.leaked[0], `"warning"`) {
		t.Errorf("planted = %v, leaked = %q; want the warning line", res.planted, res.leaked)
	}
}

func TestRunOnceRecordsNoLeakWithoutTheMarker(t *testing.T) {
	res := runOnce(t.Context(), t, echoFixture(t, "metadata only"), nil, nil)
	if res.err != nil {
		t.Fatalf("run: %v", res.err)
	}
	if res.planted || len(res.leaked) != 0 {
		t.Errorf("planted = %v, leaked = %q; want neither", res.planted, res.leaked)
	}
}
