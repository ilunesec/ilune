package conformance

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const (
	automationAccount = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg" +
		"/providers/Microsoft.Automation/automationAccounts/runbooks"
	vpnConnection = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg" +
		"/providers/Microsoft.Network/connections/vpn"
)

// careless reads one extra path after its items. If that gets no answer, it
// tries once more and then ignores the failure, so a refusal leaves its unit
// complete.
type careless struct {
	base, extra, extraInCheck, extraAfterFailure string
}

func (careless) Metadata() sdk.Metadata {
	meta := echo{}.Metadata()
	meta.ID, meta.Namespaces = "careless", []string{"careless"}
	return meta
}

func (c careless) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	if err := c.supporting(ctx, req.HTTP, c.extraInCheck); err != nil {
		return nil, err
	}
	return []sdk.Prediction{{Unit: "items/source", Access: sdk.AccessSufficient}}, nil
}

func (c careless) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	run := &fetch.Run{Ctx: ctx, Emit: emit}
	return run.Unit("items/source", func() error {
		if _, err := c.get(ctx, req.HTTP, "/items"); err != nil {
			return errors.Join(err, c.supporting(ctx, req.HTTP, c.extraAfterFailure))
		}
		if err := c.supporting(ctx, req.HTTP, c.extra); err != nil {
			return err
		}
		return run.Track(emit.SecretEntry(record.SecretEntry{
			Key: "careless:item", Unit: "items/source", Kind: "item", Class: record.ClassSecret,
			Store:       record.Ref{Key: "careless:store", RefKind: record.RefResource},
			DisplayName: "item", Expiry: record.ExpiryUnknown, State: record.CredentialStateUnknown,
		}))
	})
}

func (c careless) supporting(ctx context.Context, client *http.Client, path string) error {
	if path == "" {
		return nil
	}
	answered, err := c.get(ctx, client, path)
	if !answered {
		answered, err = c.get(ctx, client, path)
	}
	if !answered {
		return nil
	}
	return err
}

func (c careless) get(
	ctx context.Context, client *http.Client, path string,
) (answered bool, err error) {
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
		if err != nil {
			return false, err
		}
		response, err := client.Do(request)
		if err != nil {
			return false, err
		}
		_, err = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode == http.StatusTooManyRequests {
			continue
		}
		if err == nil && response.StatusCode != http.StatusOK {
			err = &fetch.StatusError{Status: response.StatusCode, Path: path}
		}
		return true, err
	}
}

func carelessFixture(t *testing.T, connector careless) Fixture {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"value":"`+secretMarker+`"}`)
	}))
	t.Cleanup(server.Close)
	connector.base = server.URL
	return Fixture{Setup: func(*testing.T) (sdk.Connector, *http.Client) {
		return connector, server.Client()
	}}
}

func TestConformancePassesReadsOfTheResourceItself(t *testing.T) {
	for _, path := range []string{automationAccount, vpnConnection} {
		Run(t, carelessFixture(t, careless{extra: path, extraInCheck: path}))
	}
}

const (
	carelessPath    = "ILUNE_CONFORMANCE_CARELESS_PATH"
	carelessCheck   = "ILUNE_CONFORMANCE_CARELESS_CHECK"
	carelessFailure = "ILUNE_CONFORMANCE_CARELESS_FAILURE"
)

// TestCarelessConnector runs only in the child process that
// TestConformanceFailsRefusedReads starts, because a failing suite would also
// fail its parent test.
func TestCarelessConnector(t *testing.T) {
	connector := careless{
		extra: os.Getenv(carelessPath), extraInCheck: os.Getenv(carelessCheck),
		extraAfterFailure: os.Getenv(carelessFailure),
	}
	if connector == (careless{}) {
		t.Skip("runs in a child process")
	}
	Run(t, carelessFixture(t, connector))
}

// A connector that asks for a path the guard refuses must fail its own
// conformance test with the guard's reason, even if it ignores the refusal.
func TestConformanceFailsRefusedReads(t *testing.T) {
	tests := []struct{ name, variable, path, subtest, reason string }{
		{
			"automation keys", carelessPath, automationAccount + "/agentRegistrationInformation",
			"read_only", "it returns the Automation account's agent registration keys",
		},
		{
			"shared key", carelessPath, vpnConnection + "/sharedkey",
			"read_only", "it returns the VPN gateway connection's shared key",
		},
		{
			"another spelling", carelessPath, vpnConnection + "/x/..%2FSHAREDKEY",
			"read_only", "it returns the VPN gateway connection's shared key",
		},
		{
			"during Check", carelessCheck, vpnConnection + "/sharedkey",
			"check_predicts_every_unit", "it returns the VPN gateway connection's shared key",
		},
		{
			"after a failed read", carelessFailure, vpnConnection + "/sharedkey",
			"fault_injection", "it returns the VPN gateway connection's shared key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//nolint:gosec // G204: this test binary runs itself.
			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCarelessConnector$")
			child.Env = append(os.Environ(), tt.variable+"="+tt.path)
			out, err := child.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "guard refused GET request to ") ||
				!strings.Contains(string(out), tt.reason) ||
				!strings.Contains(string(out), "--- FAIL: TestCarelessConnector/"+tt.subtest) {
				t.Errorf("error %v, want %s to fail with %q:\n%s", err, tt.subtest, tt.reason, out)
			}
		})
	}
}

// A connector that retries a refused request made one mistake, not several.
func TestRunOnceNotesEachRefusalOnce(t *testing.T) {
	path := vpnConnection + "/sharedkey"
	res := runOnce(t.Context(), t, carelessFixture(t, careless{extra: path}), nil, nil)
	want := "refused GET request to " + path +
		": it returns the VPN gateway connection's shared key"
	if len(res.refused) != 1 || res.refused[0] != want {
		t.Errorf("refused = %q, want only %q", res.refused, want)
	}
}

// A connector may also ignore a refused write. The write never reaches the fake
// source, so only the guard sees it.
func TestWatchNotesRefusedWrites(t *testing.T) {
	seen := &refusals{}
	client := seen.watch(discovery.ReadOnly(&http.Client{}, nil, nil))
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPut,
		"https://source.example.test/items", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("the guard let a write through")
	}
	want := "refused PUT request to /items: a connector may only read"
	if got := seen.list(); len(got) != 1 || got[0] != want {
		t.Errorf("refused = %q, want only %q", got, want)
	}
}
