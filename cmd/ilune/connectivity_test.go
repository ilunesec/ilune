package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const (
	testTenant = "11111111-1111-1111-1111-111111111111"
	testSub    = "22222222-2222-2222-2222-222222222222"
	loginHost  = "login.microsoftonline.com"
	armHost    = "management.azure.com"
	vaultA     = "kv-a.vault.azure.net"
	vaultB     = "kv-b.vault.azure.net"
	serverHost = "ilune.example.com"
)

// azureNet is a fake network for an Azure source. It answers the check's requests, which are
// signed, and the connectivity requests, which are not, each with its own failures.
type azureNet struct {
	// vaults are the vaultUri hosts that the vault list names.
	vaults []string
	// down fails the connectivity requests to a host, and checkDown the check's requests. A
	// status in status answers a connectivity request.
	down, checkDown map[string]error
	status          map[string]int

	mu     sync.Mutex
	probes []*http.Request
}

func newAzureNet() *azureNet {
	return &azureNet{
		vaults: []string{vaultA, vaultB}, down: map[string]error{},
		checkDown: map[string]error{}, status: map[string]int{},
	}
}

// probe answers a connectivity request.
func (n *azureNet) probe(r *http.Request) (*http.Response, error) {
	n.mu.Lock()
	n.probes = append(n.probes, r)
	n.mu.Unlock()
	if err := n.down[r.URL.Host]; err != nil {
		return nil, err
	}
	status := n.status[r.URL.Host]
	if status == 0 {
		status = http.StatusUnauthorized
	}
	return answer(r, status, ""), nil
}

// check answers a request of the check, as Azure does.
func (n *azureNet) check(r *http.Request) (*http.Response, error) {
	// Ilune does not try such a failure again, which keeps the test fast.
	if err := n.checkDown[r.URL.Host]; err != nil {
		return nil, &fetch.RefusedSignInError{Err: err}
	}
	switch {
	case r.URL.Path == "/subscriptions":
		return answer(r, http.StatusOK, `{"value":[{"subscriptionId":"`+testSub+
			`","tenantId":"`+testTenant+`","state":"Enabled"}]}`), nil
	case strings.HasSuffix(r.URL.Path, "/Microsoft.KeyVault/vaults"):
		list := make([]string, len(n.vaults))
		for i, host := range n.vaults {
			list[i] = `{"id":"/subscriptions/` + testSub + `/v` + string(rune('a'+i)) +
				`","name":"kv` + string(rune('a'+i)) + `","properties":{"vaultUri":"https://` +
				host + `/"}}`
		}
		return answer(r, http.StatusOK, `{"value":[`+strings.Join(list, ",")+`]}`), nil
	}
	return answer(r, http.StatusOK, `{"value":[]}`), nil
}

func answer(r *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(body)),
	}
}

func (n *azureNet) probed() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var hosts []string
	for _, r := range n.probes {
		hosts = append(hosts, r.URL.Host)
	}
	slices.Sort(hosts)
	return hosts
}

// use makes ilune check send its requests to the fake network.
func (n *azureNet) use(t *testing.T) {
	t.Helper()
	useNetwork(t, roundTripper(n.probe), roundTripper(n.check))
}

func useNetwork(t *testing.T, probes, checks http.RoundTripper) {
	t.Helper()
	original, originalProbe := newClient, probeBase
	newClient = func(scanconfig.Source, sdk.SignIn) (*http.Client, error) {
		return &http.Client{Transport: checks}, nil
	}
	probeBase = probes
	t.Cleanup(func() { newClient, probeBase = original, originalProbe })
}

// azureConfig writes a configuration with one Azure source and a server.
func azureConfig(t *testing.T, credential string) string {
	t.Helper()
	return writeConfig(t, "server:\n  url: https://"+serverHost+
		"\n  token: ${ILUNE_TEST_PING_TOKEN}\n"+
		"sources:\n  cloud:\n    integration: azure\n    credential: "+credential+"\n"+
		"    hosts: ["+armHost+", \"*.vault.azure.net\"]\n"+
		"    settings: {tenant_id: \""+testTenant+"\"}\n")
}

const appSignIn = `{type: client_secret, client_id: app, secret_env: ILUNE_TEST_SECRET}`

// connectivityRows returns the rows of the Connectivity sections, with single spaces.
func connectivityRows(t *testing.T, stdout string) []string {
	t.Helper()
	if !strings.HasPrefix(stdout, "Connectivity\n") {
		t.Fatalf("stdout does not start with a Connectivity section:\n%s", stdout)
	}
	var rows []string
	for section := range strings.SplitSeq(stdout, "\n\n") {
		if strings.HasPrefix(section, "Connectivity") {
			for line := range strings.Lines(section) {
				rows = append(rows, strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return rows
}

func wantRows(t *testing.T, stdout string, want ...string) {
	t.Helper()
	rows := connectivityRows(t, stdout)
	for _, row := range want {
		if !slices.ContainsFunc(rows, func(got string) bool { return strings.HasPrefix(got, row) }) {
			t.Errorf("no row %q in:\n%s", row, strings.Join(rows, "\n"))
		}
	}
}

func runAzureCheck(t *testing.T, config string, args ...string) (int, string) {
	t.Helper()
	code, stdout, _ := runCommand(t, context.Background(),
		append([]string{"check", "-c", config}, args...)...)
	return code, stdout
}

// Every address that a scan calls is listed. No connectivity request carries a credential, and a
// vault that the check already reached is not asked again.
func TestCheckListsEveryAddress(t *testing.T) {
	t.Setenv("ILUNE_TEST_PING_TOKEN", "SECRET-VALUE-MUST-NEVER-APPEAR")
	network := newAzureNet()
	network.use(t)
	code, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	if code != cli.ExitOK {
		t.Fatalf("exit code = %d\n%s", code, stdout)
	}
	wantRows(t, stdout, serverHost+" connected", loginHost+" connected", armHost+" connected",
		vaultA+" connected", vaultB+" connected")
	if !strings.Contains(stdout, "Connected means only that the address answered") {
		t.Errorf("stdout does not say what connected means:\n%s", stdout)
	}
	if got, want := network.probed(), []string{serverHost, loginHost, armHost}; !slices.Equal(
		got, want) {
		t.Errorf("connectivity requests went to %v, want %v", got, want)
	}
	for _, r := range network.probes {
		if r.Method != http.MethodHead || r.Header.Get("Authorization") != "" || r.URL.User != nil ||
			r.URL.RawQuery != "" || r.Body != nil && r.Body != http.NoBody {
			t.Errorf("connectivity request %s %s with headers %v", r.Method, r.URL, r.Header)
		}
	}
}

func TestCheckSaysWhyAnAddressIsNotConnected(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"dns", &net.DNSError{Err: "no such host"}, "DNS could not find the name"},
		{"refused", refused, "the connection was refused"},
		{"tls", x509.UnknownAuthorityError{}, "the certificate was not trusted"},
		{"timeout", timeoutError{}, "timed out"},
		{"no route", &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, "there is no route"},
		{"proxy", &net.OpError{Op: "proxyconnect", Err: refused}, "the proxy could not be reached"},
		{"other", errors.New("SECRET-VALUE-MUST-NEVER-APPEAR"), "the request failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			network := newAzureNet()
			network.down[armHost] = tt.err
			network.use(t)
			code, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
			if code != cli.ExitOK {
				t.Errorf("exit code = %d, want the results to decide it", code)
			}
			wantRows(t, stdout, armHost+" not connected: "+tt.want, loginHost+" connected")
			if strings.Contains(stdout, "SECRET-VALUE") || strings.Contains(stdout, "DNS does not") {
				t.Errorf("stdout:\n%s", stdout)
			}
		})
	}
}

func TestCheckSaysWhenDNSDoesNotWork(t *testing.T) {
	network := newAzureNet()
	lookup := &net.DNSError{Err: "no such host"}
	for _, host := range []string{serverHost, loginHost, armHost, vaultA, vaultB} {
		network.down[host], network.checkDown[host] = lookup, lookup
	}
	network.use(t)
	code, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	if code != cli.ExitFailed {
		t.Errorf("exit code = %d, want %d", code, cli.ExitFailed)
	}
	wantRows(t, stdout, "DNS does not work on this machine",
		"*.vault.azure.net not tested: the lists that name them could not be read")
}

// One name that is not found can be a typing mistake, so it says nothing about the machine.
func TestCheckDoesNotBlameDNSForOneName(t *testing.T) {
	network := newAzureNet()
	lookup := &net.DNSError{Err: "no such host"}
	network.down[armHost], network.checkDown[armHost] = lookup, lookup
	network.use(t)
	config := writeConfig(t, "sources:\n  cloud:\n    integration: azure\n"+
		"    credential: {type: managed_identity}\n    hosts: ["+armHost+"]\n"+
		"    settings: {tenant_id: \""+testTenant+"\"}\n")
	_, stdout := runAzureCheck(t, config)
	wantRows(t, stdout, armHost+" not connected: DNS could not find the name")
	if strings.Contains(stdout, "DNS does not work") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestCheckSaysWhyKeyVaultsWereNotTested(t *testing.T) {
	network := newAzureNet()
	refused := &fetch.SignInError{Err: errors.New("SECRET-VALUE-MUST-NEVER-APPEAR")}
	network.checkDown[armHost] = refused
	network.use(t)
	code, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	if code != cli.ExitFailed {
		t.Errorf("exit code = %d, want %d", code, cli.ExitFailed)
	}
	wantRows(t, stdout, armHost+" connected",
		"*.vault.azure.net not tested: the sign-in failed, so their names are not known")
}

// A vault for which no token can be had was not reached by the check, so it is asked without one.
// One that never answers does not hide the others.
func TestCheckTriesAVaultThatItsOwnRequestsSaidNothingAbout(t *testing.T) {
	network := newAzureNet()
	network.checkDown[vaultA] = &fetch.SignInError{Err: errors.New("no token")}
	network.checkDown[vaultB] = context.DeadlineExceeded
	network.use(t)
	_, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	wantRows(t, stdout, vaultA+" connected", vaultB+" not connected: timed out")
	if got := network.probed(); !slices.Contains(got, vaultA) || slices.Contains(got, vaultB) {
		t.Errorf("connectivity requests went to %v, want %s and not %s", got, vaultA, vaultB)
	}
}

func TestCheckNotesAnAnswerThatAProxyCanSend(t *testing.T) {
	network := newAzureNet()
	network.status[armHost] = http.StatusBadGateway
	network.use(t)
	_, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	wantRows(t, stdout, armHost+" connected: it answered HTTP 502")
}

// A managed identity and the Azure CLI do not sign in at login.microsoftonline.com.
func TestCheckShowsNoSignInAddressThatIsNotUsed(t *testing.T) {
	for _, credential := range []string{"{type: managed_identity}", "{type: azure_cli}"} {
		t.Run(credential, func(t *testing.T) {
			network := newAzureNet()
			network.use(t)
			_, stdout := runAzureCheck(t, azureConfig(t, credential))
			wantRows(t, stdout, "sign-in not tested:", armHost+" connected")
			if strings.Contains(stdout, loginHost) || slices.Contains(network.probed(), loginHost) {
				t.Errorf("%s was tried or shown:\n%s", loginHost, stdout)
			}
		})
	}
}

// Behind a proxy, the proxy looks up the names, and the proxy gets no credential with the request.
func TestCheckGoesThroughTheProxy(t *testing.T) {
	var mu sync.Mutex
	var tunnels []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		tunnels = append(tunnels, r.Method+" "+r.Host+r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	network := newAzureNet()
	useNetwork(t, &http.Transport{Proxy: http.ProxyURL(address)}, roundTripper(network.check))
	_, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	wantRows(t, stdout, armHost+" not connected (through the proxy): the proxy did not open",
		loginHost+" not connected (through the proxy)", "The proxy looks up the names")
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(tunnels, "CONNECT "+armHost+":443") {
		t.Errorf("the proxy saw %v, want a tunnel to %s", tunnels, armHost)
	}
}

func TestCheckDoesNotTryAHostThatTheSourceDoesNotAllow(t *testing.T) {
	network := newAzureNet()
	network.use(t)
	config := writeConfig(t, "sources:\n  cloud:\n    integration: azure\n"+
		"    credential: "+appSignIn+"\n    hosts: [example.com]\n"+
		"    settings: {tenant_id: \""+testTenant+"\"}\n")
	_, stdout := runAzureCheck(t, config)
	wantRows(t, stdout, armHost+" not tested: the source's hosts setting does not list it")
	if slices.Contains(network.probed(), armHost) {
		t.Errorf("%s was tried", armHost)
	}
}

// The addresses that the configuration gives need no credential, so they are tried for a source
// that cannot be set up, and the exit code still says that it could not.
func TestCheckTriesTheAddressesOfASourceItCannotSetUp(t *testing.T) {
	network := newAzureNet()
	network.use(t)
	newClient = func(scanconfig.Source, sdk.SignIn) (*http.Client, error) {
		return nil, errors.New("environment variable ILUNE_TEST_SECRET is not set")
	}
	code, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	if code != cli.ExitUsage {
		t.Errorf("exit code = %d, want %d", code, cli.ExitUsage)
	}
	wantRows(t, stdout, loginHost+" connected", armHost+" connected",
		"*.vault.azure.net not tested: the check did not run far enough to learn their names")
}

func TestCheckSaysWhenSomeVaultsMayBeMissing(t *testing.T) {
	found := &connectivity{}
	addGaps(found, scanconfig.Source{Integration: "azure"}, checkResult{
		Source:      "cloud",
		Predictions: []prediction{{Unit: "vaults/other", Access: sdk.AccessUndetermined}},
	}, []string{vaultA})
	if len(found.Addresses) != 0 || len(found.Notes) != 1 ||
		!strings.Contains(found.Notes[0], "some may be missing") {
		t.Errorf("found = %+v, want one note that vaults may be missing", found)
	}
}

// Names from a source cannot change the terminal.
func TestCheckEscapesAVaultName(t *testing.T) {
	network := newAzureNet()
	network.vaults = []string{"kv%E2%80%AE.vault.azure.net"}
	network.use(t)
	_, stdout := runAzureCheck(t, azureConfig(t, appSignIn))
	if strings.ContainsRune(stdout, '\u202e') || !strings.Contains(stdout, `kv\u202e.vault`) {
		t.Errorf("stdout = %q, want the name escaped", stdout)
	}
}

func TestCheckWritesConnectivityAsJSON(t *testing.T) {
	network := newAzureNet()
	network.down[armHost] = &net.DNSError{Err: "no such host"}
	network.use(t)
	_, stdout := runAzureCheck(t, azureConfig(t, appSignIn), "--json")
	var results []checkResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Connectivity == nil {
		t.Fatalf("no connectivity in:\n%s", stdout)
	}
	want := address{
		Address: armHost, Status: notConnected, Reason: "dns",
		Detail: "DNS could not find the name",
	}
	if !slices.Contains(results[0].Connectivity.Addresses, want) {
		t.Errorf("addresses = %+v, want %+v", results[0].Connectivity.Addresses, want)
	}
}

// An integration that Ilune does not know the whole of says that the list may be short.
func TestCheckSaysWhenTheListMayNotBeComplete(t *testing.T) {
	useFake(t, nil)
	connectors["fake"] = func() sdk.Connector { return hostsConnector{host: "source.example"} }
	network := newAzureNet()
	probeOriginal := probeBase
	probeBase = roundTripper(network.probe)
	t.Cleanup(func() { probeBase = probeOriginal })
	config := pingConfig(t, "https://"+serverHost, "src")
	code, stdout := runAzureCheck(t, config)
	if code != cli.ExitOK {
		t.Errorf("exit code = %d", code)
	}
	wantRows(t, stdout, serverHost+" connected", "source.example connected",
		"src: only the addresses that the configuration names were tried")
}

type hostsConnector struct {
	fakeConnector
	host, authMethod string
}

func (c hostsConnector) Metadata() sdk.Metadata {
	meta := c.fakeConnector.Metadata()
	meta.Hosts = func(map[string]string) []string { return []string{c.host} }
	if c.authMethod != "" {
		meta.SignIn.AuthMethods = []string{c.authMethod}
	}
	return meta
}

// ilune ping and the sign-in test of ilune run try no address.
func TestPingTriesNoAddress(t *testing.T) {
	network := newAzureNet()
	network.use(t)
	t.Setenv("ILUNE_TEST_PING_TOKEN", "t")
	_, api := startSignInPlane(t, false)
	config := writeConfig(t, "server:\n  url: "+api+"\n  token: ${ILUNE_TEST_PING_TOKEN}\n"+
		"sources:\n  cloud:\n    integration: azure\n    credential: "+appSignIn+"\n"+
		"    hosts: ["+armHost+"]\n    settings: {tenant_id: \""+testTenant+"\"}\n")
	_, stdout, _ := runCommand(t, context.Background(), "ping", "-c", config)
	if len(network.probes) != 0 || strings.Contains(stdout, "Connectivity") {
		t.Errorf("ping tried %v:\n%s", network.probed(), stdout)
	}
}

// An address is tried once, on the port that the configuration gives.
func TestCheckTriesTheAddressThatASettingNames(t *testing.T) {
	useFake(t, nil)
	connectors["fake"] = func() sdk.Connector { return hostsConnector{host: "source.example"} }
	source := scanconfig.Source{
		Key: "src", Integration: "fake", Hosts: []string{"source.example"},
		Settings:   map[string]string{"address": "https://Source.Example:8200/v1"},
		Credential: scanconfig.Credential{Type: "vault_token"},
	}
	targets := fixedTargets(nil, source)
	if len(targets) != 1 || targets[0].url == nil || targets[0].url.Host != "Source.Example:8200" {
		t.Errorf("targets = %+v, want one for port 8200", targets)
	}
}

// The limit on requests at the same time holds for all sources together.
func TestCheckTriesAFewAddressesAtATimeForManySources(t *testing.T) {
	useFake(t, nil)
	var sources []scanconfig.Source
	for i := range 3 * scanConcurrency {
		host := fmt.Sprintf("source-%d.example", i)
		name := "fake-" + host
		connectors[name] = func() sdk.Connector { return hostsConnector{host: host} }
		t.Cleanup(func() { delete(connectors, name) })
		sources = append(sources, scanconfig.Source{
			Key: name, Integration: name, Hosts: []string{host},
			Credential: scanconfig.Credential{Type: "vault_token"},
		})
	}
	var mu sync.Mutex
	var now, most int
	count := func(change int) {
		mu.Lock()
		defer mu.Unlock()
		now += change
		most = max(most, now)
	}
	original := probeBase
	probeBase = roundTripper(func(r *http.Request) (*http.Response, error) {
		count(1)
		defer count(-1)
		time.Sleep(10 * time.Millisecond)
		return answer(r, http.StatusOK, ""), nil
	})
	t.Cleanup(func() { probeBase = original })

	results := startConnectivity(t.Context(), nil, sources).known()
	if most > scanConcurrency {
		t.Errorf("%d addresses were tried at the same time, want at most %d", most, scanConcurrency)
	}
	for i, result := range results {
		rows := result.Connectivity.Addresses
		if len(rows) != 1 || rows[0].Address != sources[i].Hosts[0] || rows[0].Status != connected {
			t.Errorf("source %d has %+v, want its own address", i, rows)
		}
	}
}

func TestCheckTriesATokenServiceOnTheSourceOnce(t *testing.T) {
	useFake(t, nil)
	connectors["fake"] = func() sdk.Connector {
		return hostsConnector{host: "source.example", authMethod: scanconfig.AuthMethodOAuth2}
	}
	file, err := loadConfig(writeConfig(t, "sources:\n  src:\n    integration: fake\n"+
		"    credential: {type: oauth2_client_credentials, client_id: app, "+
		"secret_env: ILUNE_TEST_SECRET, token_url: \"https://source.example/token\"}\n"+
		"    hosts: [source.example]\n    settings: {tenant_id: \"1111\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	targets := fixedTargets(nil, file.Sources["src"])
	if len(targets) != 1 || targets[0].url == nil || targets[0].url.Path != "/token" {
		t.Errorf("targets = %+v, want only the token address", targets)
	}
}

// An IP address needs no lookup, so it does not hide that every name failed.
func TestNoNameFoundSkipsAddressesThatAreNotNames(t *testing.T) {
	rows := []address{
		{Address: "[::1]", Status: connected},
		{Address: "127.0.0.1:8080", Status: connected},
		{Address: loginHost, Status: notConnected, Reason: "dns"},
		{Address: armHost, Status: notConnected, Reason: "dns"},
	}
	if !noNameFound(rows) {
		t.Errorf("noNameFound(%+v) = false", rows)
	}
}

// liveOutput collects what a command writes while it runs. shown is closed once stdout has the
// first part of the connectivity.
type liveOutput struct {
	mu          sync.Mutex
	out, errOut strings.Builder
	shown       chan struct{}
	once        sync.Once
}

type streamWriter struct {
	s *liveOutput
	b *strings.Builder
}

func (w streamWriter) Write(p []byte) (int, error) {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	w.b.Write(p)
	if strings.HasPrefix(w.s.out.String(), "Connectivity\n") &&
		strings.Contains(w.s.errOut.String(), "now checking") {
		w.s.once.Do(func() { close(w.s.shown) })
	}
	return len(p), nil
}

func (s *liveOutput) text() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String(), s.errOut.String()
}

// hangingCheck starts ilune check on an Azure source whose check does not get past its first
// request until released, and waits for the first part of the output.
func hangingCheck(t *testing.T, ctx context.Context) (*liveOutput, chan struct{}, chan int) {
	t.Helper()
	network := newAzureNet()
	release := make(chan struct{})
	useNetwork(t, roundTripper(network.probe), roundTripper(
		func(r *http.Request) (*http.Response, error) {
			select {
			case <-release:
				return network.check(r)
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}))
	config := azureConfig(t, appSignIn)
	s := &liveOutput{shown: make(chan struct{})}
	code := make(chan int, 1)
	go func() {
		code <- run(ctx, []string{"check", "-c", config},
			streamWriter{s, &s.out}, streamWriter{s, &s.errOut})
	}()
	select {
	case <-s.shown:
	case <-time.After(20 * time.Second):
		out, errOut := s.text()
		t.Fatalf("no first part while the check hangs:\n%s\n%s", out, errOut)
	}
	return s, release, code
}

func TestCheckShowsTheAddressesBeforeTheCheckEnds(t *testing.T) {
	s, release, code := hangingCheck(t, context.Background())
	first, log := s.text()
	wantOrder(t, log, "now trying the addresses", "now checking what each source can read")
	for _, want := range []string{
		loginHost, armHost, serverHost,
		"cloud: more addresses, under *.vault.azure.net, follow after the check",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("the first part lacks %q:\n%s", want, first)
		}
	}
	if strings.Contains(first, "cloud (azure)") || strings.Contains(first, vaultA) {
		t.Errorf("the first part is too much:\n%s", first)
	}
	close(release)
	if got := <-code; got != cli.ExitOK {
		t.Errorf("exit code = %d", got)
	}
	all, _ := s.text()
	rest := strings.TrimPrefix(all, first)
	wantOrder(t, rest, "Connectivity of the key vaults\n", vaultA, vaultB, "cloud (azure)")
	for _, once := range []string{
		loginHost, armHost, serverHost, vaultA, vaultB, "Connected means only",
	} {
		if got := strings.Count(all, once); got != 1 {
			t.Errorf("%q is shown %d times:\n%s", once, got, all)
		}
	}
}

func wantOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	at := 0
	for _, part := range parts {
		i := strings.Index(text[at:], part)
		if i < 0 {
			t.Errorf("no %q after byte %d of:\n%s", part, at, text)
			return
		}
		at += i + len(part)
	}
}

func TestCheckCancelledKeepsTheFirstPart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s, _, code := hangingCheck(t, ctx)
	first, _ := s.text()
	cancel()
	if got := <-code; got != cli.ExitCancelled {
		t.Errorf("exit code = %d, want %d", got, cli.ExitCancelled)
	}
	all, _ := s.text()
	if !strings.HasPrefix(all, first) || strings.Contains(all, "Connectivity of") {
		t.Errorf("stdout:\n%s", all)
	}
}

// A run that is cancelled after the checks, while a vault is tried, still exits as cancelled.
func TestCheckCancelledWhileAVaultIsTriedExitsCancelled(t *testing.T) {
	network := newAzureNet()
	network.checkDown[vaultA] = &fetch.SignInError{Err: errors.New("no token")}
	network.vaults = []string{vaultA}
	ctx, cancel := context.WithCancel(context.Background())
	useNetwork(t, roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == vaultA {
			cancel()
			return nil, ctx.Err()
		}
		return network.probe(r)
	}), roundTripper(network.check))
	code, stdout, _ := runCommand(t, ctx, "check", "-c", azureConfig(t, appSignIn))
	if code != cli.ExitCancelled {
		t.Errorf("exit code = %d, want %d", code, cli.ExitCancelled)
	}
	wantRows(t, stdout, armHost+" connected")
}

// A token service on another port of the source's host is another address.
func TestCheckTriesATokenServiceOnAnotherPortApart(t *testing.T) {
	useFake(t, nil)
	connectors["fake"] = func() sdk.Connector {
		return hostsConnector{host: "source.example", authMethod: scanconfig.AuthMethodOAuth2}
	}
	file, err := loadConfig(writeConfig(t, "sources:\n  src:\n    integration: fake\n"+
		"    credential: {type: oauth2_client_credentials, client_id: app, "+
		"secret_env: ILUNE_TEST_SECRET, token_url: \"https://source.example:8443/token\"}\n"+
		"    hosts: [source.example]\n    settings: {tenant_id: \"1111\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if targets := fixedTargets(nil, file.Sources["src"]); len(targets) != 2 {
		t.Errorf("targets = %+v, want both ports", targets)
	}
}

// Host names do not differ by case, and https means port 443.
func TestCheckListsAFoundAddressThatIsAlreadyListedOnce(t *testing.T) {
	found := &connectivity{Addresses: []address{{Address: "Source.Example:443", Status: connected}}}
	p := &prober{ctx: context.Background()}
	p.addFound(found, scanconfig.Source{Integration: "entra"}, checkResult{
		seen: map[string]observation{"source.example": {status: http.StatusOK}},
	})
	if len(found.Addresses) != 1 {
		t.Errorf("addresses = %+v, want one", found.Addresses)
	}
}
