package azure

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// addVault adds a vault on its own host, with the content of shared-kv.
func addVault(f *fakeAzure, name string) {
	f.fixture.Data[name] = f.fixture.Data["shared-kv"]
	f.fixture.Items[name] = f.fixture.Items["shared-kv"]
	f.fixture.Vaults = append(f.fixture.Vaults, json.RawMessage(`{
		"id": "/subscriptions/`+testSubscription+
		`/resourceGroups/more/providers/Microsoft.KeyVault/vaults/`+name+`",
		"name": "`+name+`",
		"properties": {"tenantId": "`+testTenant+`", "vaultUri": "`+
		f.startVault(name).URL+`/", "enableRbacAuthorization": true}
	}`))
}

// One vault's answer says nothing about another, even with the same permission
// model: each vault can have its own role assignments and firewall.
func TestCheckAsksEveryVault(t *testing.T) {
	for _, blocked := range []string{"aardvark-kv", "shared-kv"} {
		f := newFakeAzure(t)
		addVault(f, "aardvark-kv")
		f.refuse(blocked+"/secrets", "ForbiddenByFirewall")
		predictions := checkAll(t, f)
		for _, name := range []string{"aardvark-kv", "shared-kv"} {
			want := sdk.AccessSufficient
			if name == blocked {
				want = sdk.AccessInsufficient
			}
			if got := predictions[inVault(UnitSecrets, name)]; got.Access != want {
				t.Errorf("%s blocked: %s = %+v, want %s", blocked, name, got, want)
			}
		}
	}
}

func TestCheckSaysWhyAVaultRefused(t *testing.T) {
	const role, firewall = "Assign Key Vault Reader", "firewall refused"
	const unsure = "could not tell whether it is the permission or the firewall"
	tests := []struct {
		code         string
		want, unwant []string
	}{
		{"ForbiddenByFirewall", []string{firewall}, []string{role, unsure}},
		{"ForbiddenByRbac", []string{role}, []string{"firewall"}},
		{"AccessDenied", []string{role}, []string{"firewall"}},
		{"SomethingElse", []string{role, "firewall", unsure}, []string{"SomethingElse", "Azure did"}},
		{"", []string{role, "firewall", unsure}, []string{"Azure did"}},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			f := newFakeAzure(t)
			f.refuse("shared-kv/secrets", tt.code)
			checkVault(t, checkAll(t, f), inVault(UnitSecrets, "shared-kv"), vaultExpect{
				access: sdk.AccessInsufficient, detail: tt.want,
				notInIt: append(tt.unwant, "SECRET-VALUE-MUST-NEVER-APPEAR"),
			})
		})
	}
}

func TestCheckTriesEverySubscription(t *testing.T) {
	const added = 40
	f := newFakeAzure(t)
	for n := range added {
		id := fmt.Sprintf("aaaaaaaa-0000-0000-0000-%012d", n)
		f.fixture.Subscriptions = append(f.fixture.Subscriptions, json.RawMessage(fmt.Sprintf(
			`{"subscriptionId":%q,"tenantId":%q,"state":"Enabled"}`, id, testTenant)))
		f.fail("arm:/subscriptions/"+id+"/providers/Microsoft.Storage/storageAccounts",
			http.StatusForbidden)
		f.fixture.ARM["/subscriptions/"+id+
			"/providers/Microsoft.Storage/storageAccounts?api-version="+storageAPIVersion] = nil
	}
	refused := 0
	for _, p := range checkAll(t, f) {
		if p.Unit.Kind() == UnitStorageAccounts && p.Access == sdk.AccessInsufficient {
			refused++
		}
		if strings.Contains(p.Detail, "not probed") {
			t.Errorf("%s was not tried: %s", p.Unit, p.Detail)
		}
	}
	if refused != added {
		t.Errorf("%d subscriptions answered for storage accounts, want %d", refused, added)
	}
}

// shortProbeLimit is for tests in which one vault runs out of time.
const shortProbeLimit = 3 * time.Second

// vaultTransport answers requests to one vault itself, and passes the others on.
type vaultTransport struct {
	next http.RoundTripper
	host string
	fail func(*http.Request) error
}

func (v vaultTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == v.host {
		return nil, v.fail(r)
	}
	return v.next.RoundTrip(r)
}

// checkWithBrokenVault checks the fake with every request to shared-kv failing.
func checkWithBrokenVault(
	t *testing.T, f *fakeAzure, probeLimit time.Duration, fail func(*http.Request) error,
) map[record.Unit]sdk.Prediction {
	t.Helper()
	client := *f.client()
	client.Transport = vaultTransport{
		next: client.Transport, fail: fail,
		host: strings.TrimPrefix(f.vaults["shared-kv"].URL, "https://"),
	}
	connector := testConnector(f)
	connector.probeLimit = probeLimit
	predictions, err := connector.Check(t.Context(), sdk.Request{
		Config: testConfig(), HTTP: &client,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	byUnit := map[record.Unit]sdk.Prediction{}
	for _, p := range predictions {
		byUnit[p.Unit] = p
	}
	return byUnit
}

func TestCheckTellsNetworkProblemsApart(t *testing.T) {
	tests := map[string]struct {
		err  error
		want string
	}{
		"name": {&net.DNSError{Err: "no such host", IsNotFound: true}, "name was not found"},
		"refused": {
			&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "connection was refused",
		},
		"certificate": {x509.UnknownAuthorityError{}, "certificate was not trusted"},
		"timeout":     {&net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, "no answer in time"},
		"route":       {&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, "could not be reached"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			predictions := checkWithBrokenVault(t, newFakeAzure(t), time.Minute,
				func(*http.Request) error { return tt.err })
			checkVault(t, predictions, inVault(UnitSecrets, "shared-kv"), vaultExpect{
				access: sdk.AccessUndetermined, detail: []string{tt.want},
				notInIt: []string{"Key Vault Reader"},
			})
			checkVault(t, predictions, inVault(UnitSecrets, "billing-kv"),
				vaultExpect{access: sdk.AccessSufficient})
		})
	}
}

func TestCheckGivesUpOnAVaultThatDoesNotAnswer(t *testing.T) {
	// The limit is long enough for a healthy vault on a busy machine.
	predictions := checkWithBrokenVault(t, newFakeAzure(t), shortProbeLimit,
		func(r *http.Request) error {
			<-r.Context().Done()
			return r.Context().Err()
		})
	for _, kind := range []string{UnitSecrets, UnitKeys, UnitCertificates} {
		checkVault(t, predictions, inVault(kind, "shared-kv"), vaultExpect{
			access: sdk.AccessUndetermined, detail: []string{"no answer in time"},
		})
		checkVault(t, predictions, inVault(kind, "billing-kv"),
			vaultExpect{access: sdk.AccessSufficient})
	}
}

// A throttled vault stays throttled, also when the time limit ends the wait for
// the next attempt.
func TestCheckReportsThrottling(t *testing.T) {
	for name, limit := range map[string]time.Duration{
		"every attempt": time.Minute, "limit during the wait": shortProbeLimit,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAzure(t)
			f.fail("shared-kv/secrets", http.StatusTooManyRequests)
			connector := testConnector(f)
			connector.probeLimit = limit
			if limit == shortProbeLimit {
				connector.sleep = func(ctx context.Context, _ time.Duration) error {
					<-ctx.Done()
					return ctx.Err()
				}
			}
			predictions, err := connector.Check(t.Context(), sdk.Request{
				Config: testConfig(), HTTP: f.client(),
			})
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			for _, p := range predictions {
				if p.Unit == inVault(UnitSecrets, "shared-kv") &&
					(p.Access != sdk.AccessUndetermined || !strings.Contains(p.Detail, "throttled")) {
					t.Errorf("secrets = %+v, want undetermined and throttled", p)
				}
			}
		})
	}
}

func TestInParallelLimitsAndStops(t *testing.T) {
	var running, peak, done atomic.Int32
	inParallel(t.Context(), 100, func(int) {
		now := running.Add(1)
		for seen := peak.Load(); now > seen && !peak.CompareAndSwap(seen, now); {
			seen = peak.Load()
		}
		time.Sleep(time.Millisecond)
		running.Add(-1)
		done.Add(1)
	})
	if done.Load() != 100 || peak.Load() < 2 || peak.Load() > maxParallelChecks {
		t.Errorf("done %d, peak %d, want 100 and 2 to %d", done.Load(), peak.Load(),
			maxParallelChecks)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var started atomic.Int32
	inParallel(ctx, 100, func(int) {
		started.Add(1)
		cancel()
	})
	if started.Load() > maxParallelChecks {
		t.Errorf("%d calls started, want none after the cancellation", started.Load())
	}
	// A slot is free here, so only the check of ctx stops the first call.
	for range 100 {
		inParallel(ctx, 1, func(int) { t.Fatal("called after the context ended") })
	}
}

// pathRecorder keeps the path of every request.
type pathRecorder struct {
	next  http.RoundTripper
	mu    *sync.Mutex
	paths *[]string
}

func (p pathRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	*p.paths = append(*p.paths, r.URL.Path)
	p.mu.Unlock()
	return p.next.RoundTrip(r)
}

func TestCheckSignInOnlyListsTheSubscriptions(t *testing.T) {
	for status, want := range map[int]sdk.Access{
		0: sdk.AccessSufficient, http.StatusUnauthorized: sdk.AccessInsufficient,
	} {
		f := newFakeAzure(t)
		if status != 0 {
			f.fail("arm", status)
		}
		var paths []string
		client := *f.client()
		client.Transport = pathRecorder{next: client.Transport, mu: &sync.Mutex{}, paths: &paths}
		predictions, err := testConnector(f).CheckSignIn(t.Context(), sdk.Request{
			Config: testConfig(), HTTP: &client,
		})
		if err != nil {
			t.Fatalf("CheckSignIn: %v", err)
		}
		if len(predictions) != 1 || predictions[0].Access != want {
			t.Errorf("HTTP %d: predictions = %+v, want one that is %s", status, predictions, want)
		}
		for _, path := range paths {
			if path != "/subscriptions" {
				t.Errorf("CheckSignIn asked for %s", path)
			}
		}
	}
}
