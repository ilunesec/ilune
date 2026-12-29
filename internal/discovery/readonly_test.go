package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// countingServer counts the requests that reach it, so a test can tell a
// refused request from one the source answered.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	reached := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached.Add(1)
	}))
	t.Cleanup(server.Close)
	return server, reached
}

func send(t *testing.T, client *http.Client, request *http.Request) error {
	t.Helper()
	response, err := client.Do(request)
	if err == nil {
		_ = response.Body.Close()
	}
	return err
}

func TestReadOnlyRefusesWrites(t *testing.T) {
	server, reached := countingServer(t)
	client := ReadOnly(server.Client(), []string{"/secret-id-accessor/lookup"},
		[]string{"secretsmanager.ListSecrets"})

	tests := []struct {
		method, path, target string
		allowed              bool
	}{
		{http.MethodPost, "/", "secretsmanager.ListSecrets", true},
		{http.MethodPost, "/", "secretsmanager.PutSecretValue", false},
		{http.MethodPost, "/", "secretsmanager.ListSecretsX", false},
		{http.MethodPost, "/", "", false},
		{http.MethodPut, "/", "secretsmanager.ListSecrets", false},
		{http.MethodGet, "/v1/sys/auth", "", true},
		{http.MethodHead, "/v1/sys/health", "", true},
		{http.MethodPost, "/v1/auth/approle/role/ci/secret-id-accessor/lookup", "", true},
		{http.MethodPost, "/v1/auth/approle/role/ci/secret-id-accessor/destroy", "", false},
		{http.MethodPost, "/v1/auth/approle/role/ci/secret-id-accessor/lookup/x", "", false},
		{http.MethodPut, "/v1/auth/approle/role/ci/secret-id-accessor/lookup", "", false},
		{http.MethodDelete, "/v1/auth/approle/role/ci", "", false},
		{"LIST", "/v1/auth/approle/role", "", false},
	}
	for _, tt := range tests {
		before := reached.Load()
		request, err := http.NewRequestWithContext(context.Background(), tt.method, server.URL+tt.path,
			strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		if tt.target != "" {
			request.Header.Set("X-Amz-Target", tt.target)
		}
		err = send(t, client, request)
		if got := err == nil && reached.Load() > before; got != tt.allowed {
			t.Errorf("%s %s %s: allowed = %v, want %v (error %v)", tt.method, tt.path, tt.target,
				got, tt.allowed, err)
		}
		if !tt.allowed && reached.Load() > before {
			t.Errorf("%s %s %s: reached the source", tt.method, tt.path, tt.target)
		}
	}
}

const keysReason = "it returns the Automation account's agent registration keys"

const automationAccount = "/subscriptions/00000000-0000-0000-0000-000000000000" +
	"/resourceGroups/rg/providers/Microsoft.Automation/automationAccounts/runbooks"

// The Automation account's agent registration keys must not be readable,
// however the path is written. The account itself, and paths that only contain
// the same word, must still be readable.
func TestReadOnlyRefusesSecretReads(t *testing.T) {
	server, reached := countingServer(t)
	client := ReadOnly(server.Client(), []string{"/agentRegistrationInformation"}, nil)

	tests := []struct {
		method, path string
		allowed      bool
	}{
		{http.MethodGet, automationAccount, true},
		{http.MethodGet, automationAccount + "/runbooks?api-version=2023-11-01", true},
		{http.MethodGet, automationAccount + "/agentRegistrationInformationHistory", true},
		{http.MethodGet, automationAccount + "/x-agentRegistrationInformation", true},
		{http.MethodGet, "/secrets/agentRegistrationInformation", true},
		{http.MethodGet, "/secrets/discount-100%25", true},
		{http.MethodGet, "/secrets/a%2525252525252Fb", true},
		{
			http.MethodGet, "/v1/secret/metadata/automationAccounts/prod/agentRegistrationInformation",
			true,
		},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation", false},
		{http.MethodHead, automationAccount + "/agentRegistrationInformation", false},
		{http.MethodPost, automationAccount + "/agentRegistrationInformation", false},
		{http.MethodPost, automationAccount + "/agentRegistrationInformation/regenerateKey", false},
		{
			http.MethodGet, automationAccount + "/agentRegistrationInformation?api-version=2023-11-01",
			false,
		},
		{http.MethodGet, strings.ToLower(automationAccount) + "/AGENTREGISTRATIONINFORMATION", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation/", false},
		{http.MethodGet, automationAccount + "//agentRegistrationInformation", false},
		{http.MethodGet, strings.ReplaceAll(automationAccount, "/", "//") +
			"//agentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "%2FagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "%252FagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "%25252FagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "%252525252FagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "%2525252525252FagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation.", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation%20", false},
		{http.MethodGet, automationAccount + "%252FagentRegistrationInformation/%25zz", false},
		{http.MethodGet, automationAccount + "/%61gentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "/./agentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "/x/../agentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation/x/..", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation/..", false},
		{http.MethodGet, automationAccount + "%5CagentRegistrationInformation", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation;x=1", false},
		{http.MethodGet, automationAccount + "/agentRegistrationInformation%3Fapi-version=1", false},
	}
	for _, tt := range tests {
		before := reached.Load()
		request, err := http.NewRequestWithContext(context.Background(), tt.method,
			server.URL+tt.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = send(t, client, request)
		if got := err == nil && reached.Load() > before; got != tt.allowed {
			t.Errorf("%s %s: allowed = %v, want %v (error %v)", tt.method, tt.path, got,
				tt.allowed, err)
		}
		if !tt.allowed && (reached.Load() > before || err == nil ||
			!strings.Contains(err.Error(), keysReason)) {
			t.Errorf("%s %s: reached %v, error %v, want a refusal naming the agent "+
				"registration keys", tt.method, tt.path, reached.Load() > before, err)
		}
	}
}

// Decoding a crafted path is limited, so a path that is still encoded after the
// limit is refused rather than checked in part.
func TestReadOnlyRefusesPathsEncodedTooDeep(t *testing.T) {
	server, reached := countingServer(t)
	client := ReadOnly(server.Client(), nil, nil)
	path := "/secrets/a%" + strings.Repeat("25", maxDecodes+1) + "2Fb"
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = send(t, client, request)
	want := fmt.Sprintf("its path does not decode: still encoded after %d decodes", maxDecodes)
	if reached.Load() > 0 || err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("reached %d, error %v, want a refusal containing %q", reached.Load(), err, want)
	}
}

// An opaque URL replaces the path on the wire, so the guard must check it too.
func TestReadOnlyRefusesSecretReadsInOpaqueURLs(t *testing.T) {
	server, reached := countingServer(t)
	client := ReadOnly(server.Client(), nil, nil)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL,
		nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := automationAccount + "/agentRegistrationInformation"
	tests := []struct {
		opaque  string
		allowed bool
	}{
		{"//" + request.URL.Host + keys, false},
		{"//user:PASSWORD-MUST-NOT-APPEAR@" + request.URL.Host + keys, false},
		{"//" + request.URL.Host + "/status?next=" + keys, true},
	}
	for _, tt := range tests {
		before := reached.Load()
		request.URL.Opaque = tt.opaque
		err := send(t, client, request)
		if got := err == nil && reached.Load() > before; got != tt.allowed {
			t.Errorf("opaque %s: allowed = %v, want %v (error %v)", tt.opaque, got, tt.allowed, err)
		}
		if tt.allowed {
			continue
		}
		// The client's error repeats the whole URL, so only the guard's part of
		// it is checked.
		_, refusal, _ := strings.Cut(fmt.Sprint(err), ": refused ")
		if reached.Load() > before || refusal != "GET request to "+keys+": "+keysReason {
			t.Errorf("opaque %s: refusal %q, want the path without the authority", tt.opaque,
				refusal)
		}
	}
}

func TestReadOnlyLeavesTheOriginalClient(t *testing.T) {
	original := &http.Client{}
	guarded := ReadOnly(original, nil, nil)
	if original.Transport != nil || guarded.Transport == nil {
		t.Errorf("original transport %v, guarded %v", original.Transport, guarded.Transport)
	}
}

const resourceGroup = "/subscriptions/00000000-0000-0000-0000-000000000000" +
	"/resourceGroups/rg/providers/"

var secretPaths = []struct {
	refused []string
	reason  string
	allowed []string
}{
	{
		refused: []string{resourceGroup + "Microsoft.Network/connections/vpn/sharedkey"},
		reason:  "it returns the VPN gateway connection's shared key",
		allowed: []string{
			resourceGroup + "Microsoft.Network/connections",
			resourceGroup + "Microsoft.Network/connections/vpn",
			resourceGroup + "Microsoft.Network/connections/sharedkey",
			resourceGroup + "Microsoft.Network/connections/vpn/sharedKeyLength",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.Network/expressRouteCircuits/er/authorizations",
			resourceGroup + "Microsoft.Network/expressRouteCircuits/er/authorizations/partner",
		},
		reason: "it returns the ExpressRoute circuit's authorization keys",
		allowed: []string{
			resourceGroup + "Microsoft.Network/expressRouteCircuits/er",
			resourceGroup + "Microsoft.Network/expressRouteCircuits/er/peerings",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.Network/expressRoutePorts/port/authorizations",
			resourceGroup + "Microsoft.Network/expressRoutePorts/port/authorizations/partner",
		},
		reason: "it returns the ExpressRoute port's authorization keys",
		allowed: []string{
			resourceGroup + "Microsoft.Network/expressRoutePorts/port",
			resourceGroup + "Microsoft.Network/expressRoutePorts/port/links",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.AVS/privateClouds/cloud/authorizations",
			resourceGroup + "Microsoft.AVS/privateClouds/cloud/authorizations/gateway",
		},
		reason: "it returns the private cloud's ExpressRoute authorization keys",
		allowed: []string{
			resourceGroup + "Microsoft.AVS/privateClouds/cloud",
			resourceGroup + "Microsoft.AVS/privateClouds/cloud/clusters",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.AVS/privateClouds/cloud/hcxEnterpriseSites",
			resourceGroup + "Microsoft.AVS/privateClouds/cloud/hcxEnterpriseSites/site",
		},
		reason:  "it returns the private cloud's HCX activation keys",
		allowed: []string{resourceGroup + "Microsoft.AVS/privateClouds/hcxEnterpriseSites"},
	},
	{
		refused: []string{resourceGroup + "Microsoft.DocumentDB/databaseAccounts/db/readonlykeys"},
		reason:  "it returns the Cosmos DB account's read-only keys",
		allowed: []string{
			resourceGroup + "Microsoft.DocumentDB/databaseAccounts/db",
			resourceGroup + "Microsoft.DocumentDB/databaseAccounts/db/sqlDatabases",
		},
	},
	{
		refused: []string{resourceGroup + "Microsoft.Web/sites/app/functions/admin/token"},
		reason:  "it returns a token for the function app's master key",
		allowed: []string{
			resourceGroup + "Microsoft.Web/sites/app",
			resourceGroup + "Microsoft.Web/sites/app/functions",
			resourceGroup + "Microsoft.Web/sites/app/functions/admin",
			resourceGroup + "Microsoft.Web/sites/app/functions/token",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.Web/sites/app/slots/staging/functions/admin/token",
		},
		reason: "it returns a token for the function app slot's master key",
		allowed: []string{
			resourceGroup + "Microsoft.Web/sites/app/slots/staging",
			resourceGroup + "Microsoft.Web/sites/app/slots/staging/functions",
		},
	},
	{
		refused: []string{"/providers/Microsoft.Web/publishingUsers/web"},
		reason:  "it returns the App Service publishing password",
		allowed: []string{resourceGroup + "Microsoft.Web/sites/publishingUsers/web"},
	},
	{
		refused: []string{
			"/providers/Microsoft.Web/sourcecontrols",
			"/providers/Microsoft.Web/sourcecontrols/GitHub",
		},
		reason:  "it returns source control OAuth tokens",
		allowed: []string{resourceGroup + "Microsoft.Web/sites/app/sourcecontrols/web"},
	},
	{
		refused: []string{resourceGroup + "Microsoft.MachineLearning/webServices/model/listKeys"},
		reason:  "it returns the Machine Learning web service's access keys",
		allowed: []string{
			resourceGroup + "Microsoft.MachineLearning/webServices",
			resourceGroup + "Microsoft.MachineLearning/webServices/model",
		},
	},
	{
		refused: []string{
			resourceGroup +
				"Microsoft.RecoveryServices/vaults/backup/extendedInformation/vaultExtendedInfo",
		},
		reason: "it returns the Recovery Services vault's integrity and encryption keys",
		allowed: []string{
			resourceGroup + "Microsoft.RecoveryServices/vaults/backup",
			resourceGroup +
				"Microsoft.KeyVault/vaults/backup/extendedInformation/vaultExtendedInfo",
		},
	},
	{
		refused: []string{
			resourceGroup +
				"Microsoft.RecoveryServices/vaults/backup/backupJobs/operationResults/1",
		},
		reason: "it returns the SAS key of a backup job export",
		allowed: []string{
			resourceGroup + "Microsoft.RecoveryServices/vaults/backup/backupJobs",
			resourceGroup + "Microsoft.RecoveryServices/vaults/backup/backupJobs/job",
			resourceGroup +
				"Microsoft.RecoveryServices/vaults/backup/backupJobs/job/operationResults/1",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.DataProtection/backupVaults/backup/backupJobs/operations/1",
		},
		reason: "it returns the SAS key of a backup job export",
		allowed: []string{
			resourceGroup + "Microsoft.DataProtection/backupVaults/backup",
			resourceGroup + "Microsoft.DataProtection/backupVaults/backup/backupJobs/job",
		},
	},
	{
		refused: []string{
			resourceGroup + "Microsoft.DevTestLab/labs/lab/users/user/secrets",
			resourceGroup + "Microsoft.DevTestLab/labs/lab/users/user/secrets/token",
		},
		reason: "it can return the values of the lab user's secrets",
		allowed: []string{
			resourceGroup + "Microsoft.DevTestLab/labs/lab/users/user",
			resourceGroup + "Microsoft.DevTestLab/labs/lab/users/secrets",
		},
	},
}

// spellings returns path written in other ways that a server might still
// accept.
func spellings(path string) []string {
	cut := strings.LastIndex(path, "/")
	parent, last := path[:cut], path[cut+1:]
	encoded := fmt.Sprintf("%%%02x%s", last[0], last[1:])
	return []string{
		path,
		path + "?api-version=2026-01-01",
		path + "/",
		path + ".",
		path + "%20",
		path + ";x=1",
		path + "%3Fapi-version=1",
		path + "/x/..",
		path + "/..",
		strings.ToUpper(path),
		strings.ToLower(path),
		strings.ReplaceAll(path, "/", "//"),
		parent + "%2F" + last,
		parent + "%252F" + last,
		parent + "%5C" + last,
		parent + "/" + encoded,
		parent + "/./" + last,
		parent + "/x/../" + last,
	}
}

// Azure returns a secret for a plain GET of these paths. None may reach the
// source, however it is written, but the resources they belong to must stay
// readable.
func TestReadOnlyRefusesAzureSecretPaths(t *testing.T) {
	server, reached := countingServer(t)
	client := ReadOnly(server.Client(), nil, nil)
	get := func(path string) error {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
			server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return send(t, client, request)
	}
	for _, tt := range secretPaths {
		for _, path := range tt.refused {
			for _, spelling := range spellings(path) {
				before := reached.Load()
				err := get(spelling)
				if reached.Load() > before || err == nil ||
					!strings.HasSuffix(err.Error(), tt.reason) {
					t.Errorf("GET %s: reached %v, error %v, want a refusal: %s", spelling,
						reached.Load() > before, err, tt.reason)
				}
			}
		}
		for _, path := range tt.allowed {
			before := reached.Load()
			if err := get(path); err != nil || reached.Load() == before {
				t.Errorf("GET %s: error %v, want it to reach the source", path, err)
			}
		}
	}
}

// The guard matches a POST by the end of its path, so it refuses an address
// that a server could read as a different path.
func TestReadOnlyRefusesPostsAServerCouldReadDifferently(t *testing.T) {
	server, reached := countingServer(t)
	// The POSTs that the connectors declare.
	client := ReadOnly(server.Client(),
		[]string{"/list-items", "/auth-method-list", "/list-roles", "/secret-id-accessor/lookup"},
		[]string{"secretsmanager.ListSecrets"})
	const lookup = "/v1/auth/approle/role/ci/secret-id-accessor/lookup"

	tests := []struct {
		path, target, opaque string
		allowed              bool
	}{
		{path: "/list-items", allowed: true},
		{path: "/auth-method-list", allowed: true},
		{path: "/api/v2/list-roles", allowed: true},
		{path: lookup, allowed: true},
		{path: "/v1/team%20a/auth/approle/role/ci/secret-id-accessor/lookup", allowed: true},
		{path: "/discount-100%25/list-items", allowed: true},
		{path: "/", target: "secretsmanager.ListSecrets", allowed: true},
		{path: "/delete-item"},
		{path: "/delete-item/../list-items"},
		{path: "/delete-item/./list-items"},
		{path: "/delete-item/%2e%2e/list-items"},
		{path: "/delete-item/%252e%252e/list-items"},
		{path: "/delete-item%5C../list-items"},
		{path: "/delete-item/..;x/list-items"},
		{path: "/delete-item%3F/list-items"},
		{path: "/delete-item%253F/list-items"},
		{path: "/delete-item%23/list-items"},
		{path: "/delete-item%00/list-items"},
		{path: "/delete-item%2Flist-items"},
		{path: "/delete-item%2flist-items"},
		{path: "/x%2Fy", target: "secretsmanager.ListSecrets"},
		{path: "/delete-item;/list-items"},
		{path: "/delete-item;x=1/list-items"},
		{path: "/delete-item%3B/list-items"},
		{path: "/delete-item%253B/list-items"},
		{path: "/list-items", opaque: "/delete-item"},
		{path: "/list-items", opaque: "//HOST/delete-item"},
		{path: "/", target: "secretsmanager.ListSecrets", opaque: "/delete-item"},
		{path: "/x/../", target: "secretsmanager.ListSecrets"},
	}
	for _, tt := range tests {
		before := reached.Load()
		request, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
			server.URL+tt.path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		request.URL.Opaque = strings.ReplaceAll(tt.opaque, "HOST", request.URL.Host)
		if tt.target != "" {
			request.Header.Set("X-Amz-Target", tt.target)
		}
		err = send(t, client, request)
		if got := err == nil && reached.Load() > before; got != tt.allowed {
			t.Errorf("POST %s (opaque %q): allowed = %v, want %v (error %v)", tt.path, tt.opaque,
				got, tt.allowed, err)
		}
		if !tt.allowed && reached.Load() > before {
			t.Errorf("POST %s (opaque %q): reached the source", tt.path, tt.opaque)
		}
	}
}
