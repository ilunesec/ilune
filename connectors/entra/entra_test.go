package entra

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const testTenant = "aaaaaaaa-0000-4000-8000-000000000001"

const (
	reasonPermissionMissing = fetch.ReasonPermissionMissing
	reasonThrottled         = fetch.ReasonThrottled
)

var scanTime = time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

type scanResult struct {
	outcome record.Outcome
	err     error
	raw     string
	lines   []record.Line
	sleeps  []time.Duration
}

func testConnector(f *fakeGraph, sleeps *[]time.Duration) *Connector {
	var mu sync.Mutex
	return &Connector{
		graphBase: f.server.URL,
		now:       func() time.Time { return scanTime },
		sleep: func(_ context.Context, wait time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			*sleeps = append(*sleeps, wait)
			return nil
		},
	}
}

func scanFake(ctx context.Context, t *testing.T, f *fakeGraph) scanResult {
	t.Helper()
	return scanFakeTenant(ctx, t, f, testTenant)
}

func scanFakeTenant(ctx context.Context, t *testing.T, f *fakeGraph, tenant string) scanResult {
	t.Helper()
	return scanThrough(ctx, t, f, tenant, f.server.Client())
}

// scanThrough scans the fake through client, which can fail a request before it
// reaches the fake.
func scanThrough(
	ctx context.Context, t *testing.T, f *fakeGraph, tenant string, client *http.Client,
) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	res.outcome, res.err = discovery.Run(ctx, discovery.Scan{
		Connector: testConnector(f, &res.sleeps),
		Config:    map[string]string{configTenantID: tenant},
		HTTP:      client,
		Out:       &out,
		Version:   "test",
	})
	res.raw = out.String()
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line, err := record.Decode(scanner.Bytes())
		if err != nil {
			t.Fatalf("invalid stream line: %v\n%s", err, scanner.Text())
		}
		res.lines = append(res.lines, line)
	}
	return res
}

func scanTenant(t *testing.T, f *fakeGraph) scanResult {
	t.Helper()
	return scanFake(context.Background(), t, f)
}

func (r scanResult) coverage(t *testing.T, unitID string) record.Assertion {
	t.Helper()
	trailer, ok := r.lines[len(r.lines)-1].(record.Trailer)
	if !ok {
		t.Fatal("the stream has no trailer")
	}
	for _, assertion := range trailer.Coverage {
		if assertion.Unit == instance(unitID) {
			return assertion
		}
	}
	t.Fatalf("no coverage assertion for %s", unitID)
	return record.Assertion{}
}

func find[T record.Line](t *testing.T, r scanResult, key string) T {
	t.Helper()
	for _, line := range r.lines {
		typed, ok := line.(T)
		if ok && keyOf(line) == key {
			return typed
		}
	}
	var zero T
	t.Fatalf("no %T with key %q in the stream", zero, key)
	return zero
}

func keyOf(line record.Line) string {
	switch typed := line.(type) {
	case record.Identity:
		return typed.Key
	case record.Credential:
		return typed.Key
	case record.Relationship:
		return typed.Key
	case record.Usage:
		return typed.Key
	default:
		return ""
	}
}

func dataKeys(r scanResult) []string {
	var keys []string
	for _, line := range r.lines {
		if key := keyOf(line); key != "" {
			keys = append(keys, string(line.LineType())+" "+key)
		}
	}
	slices.Sort(keys)
	return keys
}

func TestDiscoverReadsTheWholeTenant(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if res.outcome != record.OutcomeComplete {
		t.Errorf("outcome = %q, want complete", res.outcome)
	}
	trailer := res.lines[len(res.lines)-1].(record.Trailer)
	want := map[record.Type]int{
		record.TypeIdentity: 11, record.TypeCredential: 5,
		record.TypeRelationship: 22, record.TypeUsage: 3,
	}
	for recordType, count := range want {
		if trailer.Records[recordType] != count {
			t.Errorf("%s records = %d, want %d", recordType, trailer.Records[recordType], count)
		}
	}
	// A password hint is the start of the secret, so showing it is also a leak.
	leaks := []string{
		"SECRET-VALUE-MUST-NEVER-APPEAR", "free text that is not collected", `"a1B"`, `"Zz9"`,
	}
	for _, leaked := range leaks {
		if strings.Contains(res.raw, leaked) {
			t.Errorf("the stream contains %q", leaked)
		}
	}
}

// The general lists also return agents. Only the agent units may record them,
// so that each is recorded once.
func TestAgentObjectsBelongToTheAgentUnits(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	agentUnits := []record.Unit{
		instance(UnitAgentBlueprints), instance(UnitAgentIdentities), instance(UnitAgentUsers),
	}
	units := map[string][]record.Unit{}
	for _, line := range res.lines {
		if identity, ok := line.(record.Identity); ok {
			units[identity.Key] = append(units[identity.Key], identity.Unit)
			if identity.Agent != slices.Contains(agentUnits, identity.Unit) {
				t.Errorf("%s (agent %v) was recorded by %s",
					identity.Key, identity.Agent, identity.Unit)
			}
		}
	}
	for _, key := range []string{
		appKey("app-blueprint"), "entra-object:" + testTenant + "/sp-blueprint",
		"entra-object:" + testTenant + "/agent-1", "entra-object:" + testTenant + "/agent-user-1",
	} {
		if len(units[key]) != 1 || !slices.Contains(agentUnits, units[key][0]) {
			t.Errorf("%s was recorded by %v, want once by an agent unit", key, units[key])
		}
	}
}

func TestApplicationMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))

	app := find[record.Identity](t, res, "entra-app:app-billing")
	if app.Category != record.CategoryApplication || app.Origin != record.OriginInternal ||
		app.SourceState != record.SourceStateEnabled || app.CreatedAt == nil {
		t.Errorf("application = %+v", app)
	}
	disabled := find[record.Identity](t, res, "entra-app:app-privileged")
	if disabled.SourceState != record.SourceStateDisabled {
		t.Errorf("a disabled application has state %q", disabled.SourceState)
	}

	secret := find[record.Credential](t, res, "entra-credential:app-billing/pw-1")
	if secret.Kind != record.CredentialSecret || secret.State != record.CredentialActive ||
		secret.Expiry != "2027-01-01T00:00:00Z" || secret.Identifiers["key_id"] != "pw-1" {
		t.Errorf("secret = %+v", secret)
	}
	certificate := find[record.Credential](t, res, "entra-credential:app-billing/cert-1")
	if certificate.Kind != record.CredentialCertificate ||
		certificate.State != record.CredentialInactive ||
		certificate.Identifiers["thumbprint"] != "0102030405060708090A0B0C0D0E0F1011121314" {
		t.Errorf("expired certificate = %+v", certificate)
	}

	owner := find[record.Relationship](t, res, "entra-owned-by:"+testTenant+"/app-obj-billing/user-1")
	if owner.To.Key != "entra-object:"+testTenant+"/user-1" || owner.To.RefKind != record.RefHuman ||
		owner.To.Contact != "ada@example.test" {
		t.Errorf("owner = %+v", owner)
	}
	trust := find[record.Relationship](t, res, "entra-fic:app-billing/fic-1")
	wantSubject := "oidc-subject:https://token.actions.githubusercontent.com|" +
		"repo:example/billing:environment:prod"
	if trust.Rel != record.RelFederatedWith || trust.To.Key != wantSubject ||
		trust.To.RefKind != record.RefExternalSubject {
		t.Errorf("federated trust = %+v", trust)
	}
}

func TestServicePrincipalMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	tests := []struct {
		key    string
		kind   string
		origin record.Origin
		state  record.SourceState
	}{
		{
			"entra-object:" + testTenant + "/sp-billing", kindServicePrincipal, record.OriginInternal,
			record.SourceStateEnabled,
		},
		{
			"entra-object:" + testTenant + "/sp-graph", kindServicePrincipal, record.OriginPlatform,
			record.SourceStateEnabled,
		},
		{
			"entra-object:" + testTenant + "/sp-vendor", kindServicePrincipal, record.OriginThirdParty,
			record.SourceStateEnabled,
		},
		{
			"entra-object:" + testTenant + "/sp-mi", kindManagedIdentity, record.OriginUnknown,
			record.SourceStateEnabled,
		},
		{
			"entra-object:" + testTenant + "/sp-privileged", kindServicePrincipal, record.OriginInternal,
			record.SourceStateDisabled,
		},
	}
	for _, tt := range tests {
		got := find[record.Identity](t, res, tt.key)
		if got.Kind != tt.kind || got.Origin != tt.origin || got.SourceState != tt.state {
			t.Errorf("%s = kind %q, origin %q, state %q; want %q, %q, %q",
				tt.key, got.Kind, got.Origin, got.SourceState, tt.kind, tt.origin, tt.state)
		}
	}
	instance := find[record.Relationship](t, res, "entra-instance:"+testTenant+"/sp-billing")
	if instance.To.Key != "entra-app:app-billing" {
		t.Errorf("instance_of points at %q", instance.To.Key)
	}
	for _, key := range dataKeys(res) {
		if strings.HasSuffix(key, "entra-instance:"+testTenant+"/sp-mi") {
			t.Error("a managed identity was linked to an application definition")
		}
	}
	find[record.Credential](t, res, "entra-credential:"+testTenant+"/sp-vendor/sp-key-1")
	symmetric := find[record.Credential](t, res, "entra-credential:"+testTenant+"/sp-vendor/sp-sym-1")
	if symmetric.Kind != record.CredentialKey || symmetric.Identifiers["thumbprint"] != "" {
		t.Errorf("a symmetric key with a 20-byte identifier = %+v, want no thumbprint", symmetric)
	}
}

func TestGrantMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	tests := []struct {
		key       string
		kind      string
		privilege bool
	}{
		{"entra-approle-assignment:" + testTenant + "/ara-1", "application_permission", false},
		{"entra-approle-assignment:" + testTenant + "/ara-2", "application_permission", true},
		{"entra-role-assignment:" + testTenant + "/dra-1", "role", false},
		{"entra-role-assignment:" + testTenant + "/dra-2", "role", true},
		{"entra-oauth2-grant:" + testTenant + "/grant-1", "delegated_permission", false},
		{"entra-oauth2-grant:" + testTenant + "/grant-2", "delegated_permission", true},
	}
	for _, tt := range tests {
		got := find[record.Relationship](t, res, tt.key)
		if got.Rel != record.RelHasPermission || got.Attributes["grant_kind"] != tt.kind ||
			got.Attributes["privileged"] != tt.privilege {
			t.Errorf("%s = %+v", tt.key, got)
		}
	}
	directory := find[record.Relationship](t, res, "entra-role-assignment:"+testTenant+"/dra-1").To
	if directory.Key != "entra-scope:"+testTenant || directory.DisplayName != "directory" {
		t.Errorf("tenant-wide role scope = %+v, want the tenant's scope named directory", directory)
	}
	permission := find[record.Relationship](t, res, "entra-approle-assignment:"+testTenant+"/ara-2")
	grant, _ := permission.Attributes["grant"].(map[string]any)
	if grant["display_name"] != "Application.ReadWrite.All" {
		t.Errorf("app permission grant = %v, want it named", permission.Attributes["grant"])
	}
	delegated := find[record.Relationship](t, res, "entra-oauth2-grant:"+testTenant+"/grant-2")
	behalf, _ := delegated.Attributes["on_behalf_of"].(map[string]any)
	if behalf["key"] != "entra-object:"+testTenant+"/user-1" {
		t.Errorf("on_behalf_of = %v", delegated.Attributes["on_behalf_of"])
	}
	for _, key := range dataKeys(res) {
		if strings.HasSuffix(key, "dra-3") {
			t.Error("a role assigned to a person was recorded as an NHI grant")
		}
	}
}

func TestUsageMapping(t *testing.T) {
	res := scanTenant(t, newFakeGraph(t))
	signIn := find[record.Usage](t, res, "entra-object:"+testTenant+"/sp-billing")
	if signIn.LastUsedAt == nil || signIn.LastUsedAt.Day() != 1 {
		t.Errorf("sign-in usage = %+v", signIn)
	}
	credential := find[record.Usage](t, res, "entra-credential:app-billing/pw-1")
	if credential.LastUsedAt == nil || credential.LastUsedAt.Day() != 15 {
		t.Errorf("credential usage = %+v, want the latest of its rows", credential)
	}
	unused := find[record.Usage](t, res, "entra-credential:"+testTenant+"/sp-vendor/sp-key-1")
	if unused.LastUsedAt != nil {
		t.Errorf("a credential with no recorded sign-in has last_used_at %v", unused.LastUsedAt)
	}
}

// A failure on any page of any request must leave the unit incomplete.
func TestAnyFailedRequestPreventsComplete(t *testing.T) {
	tests := []struct {
		path string
		page int
		unit string
	}{
		{"/v1.0/applications", 0, UnitApplications},
		{"/v1.0/applications", 1, UnitApplications},
		{"/v1.0/applications/app-obj-billing/owners", 0, UnitApplications},
		{"/v1.0/applications/app-obj-billing/federatedIdentityCredentials", 0, UnitApplications},
		{"/v1.0/servicePrincipals", 1, UnitServicePrincipals},
		{"/v1.0/servicePrincipals/sp-vendor/owners", 0, UnitServicePrincipals},
		{"/v1.0/servicePrincipals/sp-billing/appRoleAssignments", 0, UnitAppPermissions},
		{"/v1.0/servicePrincipals/sp-graph", 0, UnitAppPermissions},
		{"/beta/roleManagement/directory/roleDefinitions", 0, UnitDirectoryRoles},
		{"/v1.0/roleManagement/directory/roleAssignments", 0, UnitDirectoryRoles},
		{"/v1.0/oauth2PermissionGrants", 0, UnitDelegatedGrants},
		{"/beta/reports/servicePrincipalSignInActivities", 0, UnitSignInActivity},
		{"/beta/reports/appCredentialSignInActivities", 0, UnitCredentialActivity},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/page%d", strings.TrimPrefix(tt.path, "/"), tt.page), func(t *testing.T) {
			f := newFakeGraph(t)
			f.fail(tt.path, failure{page: tt.page, status: http.StatusInternalServerError})
			res := scanTenant(t, f)
			got := res.coverage(t, tt.unit)
			if got.Status == record.StatusComplete {
				t.Errorf("%s is complete although a request failed", tt.unit)
			}
			if res.outcome == record.OutcomeComplete {
				t.Error("the run is complete although a request failed")
			}
		})
	}
}

// refusedSignIn fails every request, like the scanner does when Microsoft Entra
// ID refuses the credential.
type refusedSignIn struct{}

func (refusedSignIn) RoundTrip(request *http.Request) (*http.Response, error) {
	refused := errors.New("AADSTS7000222: the client secret has expired " + neverAppears)
	return nil, fmt.Errorf("sign in for %q with source %q: %w",
		request.URL.Hostname(), "entra", &fetch.SignInError{Err: refused})
}

const neverAppears = "SECRET-VALUE-MUST-NEVER-APPEAR"

// The output must not include anything that Entra ID said.
func TestRefusedSignInFailsEveryArea(t *testing.T) {
	f := newFakeGraph(t)
	res := scanThrough(context.Background(), t, f, testTenant,
		&http.Client{Transport: refusedSignIn{}})
	for _, step := range unitPlan {
		got := res.coverage(t, step.id)
		if got.Status != record.StatusFailed || got.Reason != fetch.ReasonSignInFailed {
			t.Errorf("%s = %+v, want failed with reason sign_in_failed", step.id, got)
		}
	}
	if res.outcome != record.OutcomeFailed {
		t.Errorf("outcome = %q, want failed", res.outcome)
	}
	if strings.Contains(res.raw, neverAppears) || strings.Contains(res.raw, "AADSTS") {
		t.Errorf("the stream quotes the sign-in error:\n%s", res.raw)
	}
}

func TestPermissionErrors(t *testing.T) {
	t.Run("optional unit is skipped", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fail("/v1.0/oauth2PermissionGrants", failure{status: http.StatusForbidden})
		res := scanTenant(t, f)
		got := res.coverage(t, UnitDelegatedGrants)
		if got.Status != record.StatusSkipped || got.Reason != reasonPermissionMissing {
			t.Errorf("delegated_grants = %+v, want skipped for a missing permission", got)
		}
		if res.outcome != record.OutcomeCompleteWithWarnings {
			t.Errorf("outcome = %q, want complete_with_warnings", res.outcome)
		}
	})
	t.Run("required unit makes the run partial", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fail("/v1.0/applications", failure{status: http.StatusForbidden})
		res := scanTenant(t, f)
		if got := res.coverage(t, UnitApplications); got.Status != record.StatusSkipped {
			t.Errorf("applications = %+v, want skipped", got)
		}
		if res.outcome != record.OutcomePartial {
			t.Errorf("outcome = %q, want partial", res.outcome)
		}
	})
	t.Run("failure after records makes the unit partial", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fail("/v1.0/applications", failure{page: 1, status: http.StatusForbidden})
		res := scanTenant(t, f)
		got := res.coverage(t, UnitApplications)
		if got.Status != record.StatusPartial || got.Reason != reasonPermissionMissing {
			t.Errorf("applications = %+v, want partial", got)
		}
	})
}

// A 404 means the tenant does not have the thing, so it is reported as not
// available, not as a provider error.
func TestNotFound(t *testing.T) {
	t.Run("before any record the unit is skipped", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fail("/v1.0/oauth2PermissionGrants", failure{status: http.StatusNotFound})
		got := scanTenant(t, f).coverage(t, UnitDelegatedGrants)
		if got.Status != record.StatusSkipped || got.Reason != reasonNotAvailable {
			t.Errorf("delegated_grants = %+v, want skipped with %s", got, reasonNotAvailable)
		}
	})
	t.Run("after records the unit is partial", func(t *testing.T) {
		f := newFakeGraph(t)
		f.fail("/v1.0/applications", failure{page: 1, status: http.StatusNotFound})
		got := scanTenant(t, f).coverage(t, UnitApplications)
		if got.Status != record.StatusPartial || got.Reason != reasonNotAvailable {
			t.Errorf("applications = %+v, want partial with %s", got, reasonNotAvailable)
		}
	})
}

func TestThrottlingIsRetried(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/applications", failure{
		status: http.StatusTooManyRequests, retryAfter: "7", times: 2,
	})
	res := scanTenant(t, f)
	if got := res.coverage(t, UnitApplications); got.Status != record.StatusComplete {
		t.Errorf("applications = %+v, want complete after retries", got)
	}
	want := []time.Duration{7 * time.Second, 7 * time.Second}
	if !slices.Equal(res.sleeps, want) {
		t.Errorf("waits = %v, want %v from Retry-After", res.sleeps, want)
	}
}

func TestPersistentThrottlingGivesUp(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/beta/reports/servicePrincipalSignInActivities",
		failure{status: http.StatusTooManyRequests})
	res := scanTenant(t, f)
	got := res.coverage(t, UnitSignInActivity)
	if got.Status != record.StatusFailed || got.Reason != reasonThrottled {
		t.Errorf("sign_in_activity = %+v, want failed as throttled", got)
	}
	// sdk/fetch tries five times, so it waits four times.
	if len(res.sleeps) != 4 {
		t.Errorf("waited %d times, want 4", len(res.sleeps))
	}
}

func TestNextLinkMustStayOnGraph(t *testing.T) {
	f := newFakeGraph(t)
	f.nextLink["/v1.0/oauth2PermissionGrants"] = "https://attacker.example/v1.0/oauth2PermissionGrants"
	res := scanTenant(t, f)
	if got := res.coverage(t, UnitDelegatedGrants); got.Status == record.StatusComplete {
		t.Errorf("delegated_grants = %+v after a next link to another host", got)
	}
}

func TestKeysAreStable(t *testing.T) {
	first := dataKeys(scanTenant(t, newFakeGraph(t)))
	second := dataKeys(scanTenant(t, newFakeGraph(t)))
	if !slices.Equal(first, second) {
		t.Errorf("two scans of the same tenant produced different keys\n%v\n%v", first, second)
	}
}

func TestCancellationStopsTheScan(t *testing.T) {
	f := newFakeGraph(t)
	ctx, cancel := context.WithCancel(context.Background())
	connector := testConnector(f, new([]time.Duration))
	emit := &cancellingEmitter{cancel: cancel, graph: f}
	err := connector.Discover(ctx, sdk.Request{
		Config: map[string]string{configTenantID: testTenant},
		Scope:  []record.Unit{instance(UnitApplications), instance(UnitServicePrincipals)},
		HTTP:   f.server.Client(),
	}, emit)
	if err == nil {
		t.Fatal("Discover returned no error after cancellation")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, request := range f.requests[emit.requestsBefore:] {
		t.Errorf("a request was started after cancellation: %s", request)
	}
}

type cancellingEmitter struct {
	cancel func()
	graph  *fakeGraph
	// requestsBefore is how many requests the fake had served at cancellation.
	requestsBefore int
}

func (c *cancellingEmitter) Identity(record.Identity) error {
	c.graph.mu.Lock()
	c.requestsBefore = len(c.graph.requests)
	c.graph.mu.Unlock()
	c.cancel()
	return nil
}

func (c *cancellingEmitter) Credential(record.Credential) error     { return nil }
func (c *cancellingEmitter) SecretEntry(record.SecretEntry) error   { return nil }
func (c *cancellingEmitter) Relationship(record.Relationship) error { return nil }
func (c *cancellingEmitter) Usage(record.Usage) error               { return nil }
func (c *cancellingEmitter) Coverage(record.Assertion) error        { return nil }
func (c *cancellingEmitter) Warn(record.Warning) error              { return nil }

func (c *cancellingEmitter) Instance(string, string) (record.Unit, error) {
	return "", sdk.ErrNotRequested
}

func TestCheckPredictsCoverage(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/oauth2PermissionGrants", failure{status: http.StatusForbidden})
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(predictions) != len(units()) {
		t.Fatalf("got %d predictions, want one per unit", len(predictions))
	}
	for _, prediction := range predictions {
		want := sdk.AccessSufficient
		if prediction.Unit == instance(UnitDelegatedGrants) {
			want = sdk.AccessInsufficient
			if !strings.Contains(prediction.Detail, "DelegatedPermissionGrant.Read.All") {
				t.Errorf("detail %q does not name the missing permission", prediction.Detail)
			}
		}
		if prediction.Access != want {
			t.Errorf("%s = %q, want %q", prediction.Unit, prediction.Access, want)
		}
	}
}

// Only a 403 can be fixed with a permission, so a 401 says to check the
// credential.
func TestCheckTellsARefusedTokenFromAMissingPermission(t *testing.T) {
	f := newFakeGraph(t)
	f.fail("/v1.0/oauth2PermissionGrants", failure{status: http.StatusUnauthorized})
	predictions, err := testConnector(f, new([]time.Duration)).Check(context.Background(),
		sdk.Request{Config: map[string]string{configTenantID: testTenant}, HTTP: f.server.Client()})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	i := slices.IndexFunc(predictions, func(p sdk.Prediction) bool {
		return p.Unit == instance(UnitDelegatedGrants)
	})
	if i < 0 {
		t.Fatalf("Check predicted nothing for %s", UnitDelegatedGrants)
	}
	got := predictions[i]
	if got.Access != sdk.AccessInsufficient ||
		!strings.Contains(got.Detail, "did not accept the access token") ||
		strings.Contains(got.Detail, "DelegatedPermissionGrant.Read.All") {
		t.Errorf("%s = %+v, want insufficient about the token", got.Unit, got)
	}
}

func TestPrivilegedMatchesTheResource(t *testing.T) {
	tests := []struct {
		resource   guid
		permission string
		want       bool
	}{
		{microsoftGraphAppID, "RoleManagement.ReadWrite.Directory", true},
		{microsoftGraphAppID, "User.Read.All", false},
		{"some-other-api", "RoleManagement.ReadWrite.Directory", false},
		{adSynchronizationAppID, "ADSynchronization.ReadWrite.All", true},
		{microsoftGraphAppID, "ADSynchronization.ReadWrite.All", false},
		{microsoftGraphAppID, "directory.readwrite.all", true},
		{microsoftGraphAppID, "ROLEMANAGEMENT.READWRITE.DIRECTORY", true},
		{"some-other-api", "directory.readwrite.all", false},
		{microsoftGraphAppID, "directory.read.all", false},
	}
	for _, tt := range tests {
		if got := privileged(tt.resource, tt.permission); got != tt.want {
			t.Errorf("privileged(%s, %s) = %v, want %v", tt.resource, tt.permission, got, tt.want)
		}
	}
}

func TestThumbprintOnlyAcceptsDigestLengths(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"sha1", "AQIDBAUGBwgJCgsMDQ4PEBESExQ=", "0102030405060708090A0B0C0D0E0F1011121314"},
		{
			"sha256", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)),
			strings.Repeat("AB", 32),
		},
		{"19 bytes", base64.StdEncoding.EncodeToString(make([]byte, 19)), ""},
		{"21 bytes", base64.StdEncoding.EncodeToString(make([]byte, 21)), ""},
		{"31 bytes", base64.StdEncoding.EncodeToString(make([]byte, 31)), ""},
		{"33 bytes", base64.StdEncoding.EncodeToString(make([]byte, 33)), ""},
		{"3 bytes", "AQKr", ""},
		{"invalid base64", "not base64!", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		if got := thumbprint(tt.value); got != tt.want {
			t.Errorf("%s: thumbprint(%q) = %q, want %q", tt.name, tt.value, got, tt.want)
		}
	}
}

func TestMetadataIsValid(t *testing.T) {
	if err := New().Metadata().Validate(); err != nil {
		t.Fatalf("metadata: %v", err)
	}
}

// A domain name would give keys that do not match the Azure connector's, so it
// is refused before anything is read.
func TestTenantMustBeAGUID(t *testing.T) {
	const notTenant = "must be the tenant ID, a GUID"
	for name, tt := range map[string]struct{ tenant, scanError string }{
		"domain name":    {"contoso.onmicrosoft.com", notTenant},
		"empty":          {"", `"tenant_id" is required`},
		"malformed GUID": {testTenant[1:], notTenant},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeGraph(t)
			res := scanFakeTenant(context.Background(), t, f, tt.tenant)
			if res.err == nil || !strings.Contains(res.err.Error(), tt.scanError) {
				t.Errorf("scan error = %v, want %q", res.err, tt.scanError)
			}
			req := sdk.Request{
				Config: map[string]string{configTenantID: tt.tenant}, HTTP: f.server.Client(),
			}
			_, err := testConnector(f, new([]time.Duration)).Check(context.Background(), req)
			if err == nil || !strings.Contains(err.Error(), notTenant) {
				t.Fatalf("Check error = %v, want %q", err, notTenant)
			}
			if tt.tenant != "" && strings.Contains(err.Error(), tt.tenant) {
				t.Errorf("Check error %q repeats the value, which a variable may have given", err)
			}
			if len(f.requests) != 0 {
				t.Errorf("requests = %v, want none", f.requests)
			}
		})
	}
	res := scanFakeTenant(context.Background(), t, newFakeGraph(t), strings.ToUpper(testTenant))
	if res.err != nil || res.outcome != record.OutcomeComplete {
		t.Errorf("upper-case tenant ID: outcome %q, error %v; want a complete scan",
			res.outcome, res.err)
	}
}

// The Azure connector uses lower case IDs. A tenant ID typed in upper case must
// give the same keys, or Azure roles do not link to the identity.
func TestUpperCaseTenantMatchesAzureKeys(t *testing.T) {
	upper := strings.ToUpper(testTenant)
	res := scanFakeTenant(context.Background(), t, newFakeGraph(t), upper)
	if res.err != nil {
		t.Fatal(res.err)
	}
	azureKey := "entra-object:" + strings.ToLower(upper) + "/" + strings.ToLower("sp-billing")
	principal := find[record.Identity](t, res, azureKey)
	if principal.Origin != record.OriginInternal {
		t.Errorf("origin = %q, want %q: the owner tenant must match whatever its case",
			principal.Origin, record.OriginInternal)
	}
	link := find[record.Relationship](t, res, "entra-instance:"+testTenant+"/sp-billing")
	if got := link.Attributes["app_defined_in"]; got != "this_tenant" {
		t.Errorf("app_defined_in = %v, want this_tenant", got)
	}
	_, records, _ := strings.Cut(res.raw, "\n")
	if strings.Contains(records, upper) {
		t.Errorf("a key or reference keeps the tenant ID's upper case:\n%s", records)
	}
}

// Graph returns lower case IDs today, but the keys and comparisons must not
// depend on that.
func TestDecodedIDsAreLowerCased(t *testing.T) {
	upper := strings.ToUpper(testTenant)
	sp, err := decode[servicePrincipal](json.RawMessage(
		`{"id": "` + upper + `", "appId": "` + upper + `", "appOwnerOrganizationId": "` +
			upper + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	s := &scan{tenant: testTenant}
	if got, want := s.objectKey(sp.ID), "entra-object:"+testTenant+"/"+testTenant; got != want {
		t.Errorf("objectKey = %q, want %q", got, want)
	}
	if got, want := appKey(sp.AppID), "entra-app:"+testTenant; got != want {
		t.Errorf("appKey = %q, want %q", got, want)
	}
	if got := s.origin(sp.AppOwnerOrganizationID); got != record.OriginInternal {
		t.Errorf("origin = %q, want %q", got, record.OriginInternal)
	}
	if got := s.definedIn(sp.AppOwnerOrganizationID); got != "this_tenant" {
		t.Errorf("definedIn = %q, want this_tenant", got)
	}
}

// An assignment can name a role that the definition list does not hold. The
// grant is recorded, and what only the definition says is unknown.
func TestGrantOfAnUnknownDirectoryRole(t *testing.T) {
	f := newFakeGraph(t)
	f.fixture.Collections["/beta/roleManagement/directory/roleDefinitions"] = [][]json.RawMessage{{
		json.RawMessage(`{"id":"role-reports-reader","displayName":"Reports Reader",` +
			`"isPrivileged":false}`),
	}}
	assignment := func(id, principal, role string) json.RawMessage {
		return json.RawMessage(`{"id":"` + id + `","principalId":"` + principal +
			`","roleDefinitionId":"` + role + `","directoryScopeId":"/"}`)
	}
	f.fixture.Collections["/v1.0/roleManagement/directory/roleAssignments"] = [][]json.RawMessage{{
		assignment("dra-1", "sp-billing", "role-reports-reader"),
		assignment("dra-2", "sp-privileged", "role-gone"),
		assignment("dra-3", "user-1", "role-gone"),
		assignment("dra-4", "sp-billing", "role-gone"),
	}}
	res := scanTenant(t, f)

	for _, id := range []string{"dra-2", "dra-4"} {
		got := find[record.Relationship](t, res, "entra-role-assignment:"+testTenant+"/"+id)
		if value, set := got.Attributes["privileged"]; set {
			t.Errorf("%s: privileged = %v for an unknown role, want it left out", id, value)
		}
		grant, _ := got.Attributes["grant"].(map[string]any)
		if grant["key"] != "entra-role:role-gone" {
			t.Errorf("%s: grant = %v", id, got.Attributes["grant"])
		}
	}
	known := find[record.Relationship](t, res, "entra-role-assignment:"+testTenant+"/dra-1")
	if known.Attributes["privileged"] != false {
		t.Errorf("privileged = %v for a listed role, want false", known.Attributes["privileged"])
	}
	// The count is of the grants recorded, so the person's assignment is not in it.
	warned := res.warnings("role_definition_unknown")
	if len(warned) != 1 || warned[0].Count != 2 || warned[0].Unit != instance(UnitDirectoryRoles) ||
		!strings.Contains(warned[0].Message, "role-gone") {
		t.Errorf("warnings = %+v, want one on directory_roles that counts 2 grants", warned)
	}
	if got := res.coverage(t, UnitDirectoryRoles); got.Status != record.StatusComplete {
		t.Errorf("directory_roles = %+v, want complete", got)
	}
}
