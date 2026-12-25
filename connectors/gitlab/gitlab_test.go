package gitlab

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/conformance"
)

func testConnector() *Connector {
	return &Connector{
		now:   func() time.Time { return time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC) },
		sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func testConfig(f *fakeGitLab) map[string]string {
	return map[string]string{configURL: f.server.URL}
}

type scanResult struct {
	err   error
	raw   string
	host  string
	lines []record.Line
}

func scanInstance(t *testing.T, f *fakeGitLab) scanResult {
	t.Helper()
	var out bytes.Buffer
	res := scanResult{host: strings.Split(strings.TrimPrefix(f.server.URL, "https://"), ":")[0]}
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(), Config: testConfig(f), HTTP: f.server.Client(),
		Out: &out, Version: "test",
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

func credentials(r scanResult) map[string]record.Credential {
	out := map[string]record.Credential{}
	for _, line := range r.lines {
		if c, ok := line.(record.Credential); ok {
			out[c.Key] = c
		}
	}
	return out
}

var allUnits = []string{
	UnitMachineUsers, UnitAccessTokens, UnitTokenUsage, UnitDeployKeys, UnitDeployTokens,
	UnitCIVariables,
}

func TestConformance(t *testing.T) {
	f := newFakeGitLab(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsTheInstance(t *testing.T) {
	res := scanInstance(t, newFakeGitLab(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	for _, leak := range []string{"SECRET-VALUE-MUST-NEVER-APPEAR", "198.51.100.7"} {
		if strings.Contains(res.raw, leak) {
			t.Fatalf("%s reached the output", leak)
		}
	}
	for _, unit := range allUnits {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	h := res.host
	got := credentials(res)
	ci := got["gitlab-token:"+h+"/1"]
	if ci.Holder != (record.Ref{Key: "gitlab-user:" + h + "/50", RefKind: record.RefIdentity}) ||
		ci.Expiry != "2027-01-01T00:00:00Z" || ci.State != record.CredentialActive {
		t.Errorf("machine token = %+v", ci)
	}
	laptop := got["gitlab-token:"+h+"/2"]
	if laptop.Holder.RefKind != record.RefHuman || laptop.State != record.CredentialInactive ||
		laptop.Expiry != record.ExpiryNone {
		t.Errorf("person's revoked token = %+v", laptop)
	}
	if got["gitlab-token:"+h+"/3"].Holder.RefKind != record.RefIdentity {
		t.Error("the bot's token, on the second page, is not held by a machine identity")
	}
	write, read := got["gitlab-deploy-key:"+h+"/9/7"], got["gitlab-deploy-key:"+h+"/9/8"]
	if write.Attributes["access"] != "write" || read.Attributes["access"] != "read" ||
		write.Holder.Key != "gitlab-project:"+h+"/7" ||
		write.Identifiers["fingerprint_sha256"] != "SHA256:abcdef" {
		t.Errorf("deploy key uses = %+v / %+v", write, read)
	}
	if token := got["gitlab-deploy-token:"+h+"/4"]; token.Expiry != "2026-12-31T00:00:00Z" ||
		token.Holder.Key != "gitlab-instance:"+h {
		t.Errorf("deploy token = %+v", token)
	}
}

func TestVariablesAreRecordedByName(t *testing.T) {
	res := scanInstance(t, newFakeGitLab(t))
	var names []string
	for _, line := range res.lines {
		if entry, ok := line.(record.SecretEntry); ok {
			names = append(names, entry.DisplayName+" in "+entry.Store.Key)
		}
	}
	slices.Sort(names)
	h := res.host
	want := []string{
		"DB_PASSWORD in gitlab-project:" + h + "/7",
		"DEPLOY_KEY in gitlab-group:" + h + "/2",
		"INSTANCE_URL in gitlab-instance:" + h,
	}
	if !slices.Equal(names, want) {
		t.Errorf("variables = %v, want %v", names, want)
	}
}

// An instance variable has no environment scope, so its key ends at its name.
func TestVariableKeysEndWithTheirScope(t *testing.T) {
	res := scanInstance(t, newFakeGitLab(t))
	var keys []string
	for _, line := range res.lines {
		if entry, ok := line.(record.SecretEntry); ok {
			keys = append(keys, entry.Key)
		}
	}
	slices.Sort(keys)
	h := res.host
	want := []string{
		"gitlab-variable:" + h + "/group/2/DEPLOY_KEY/%2A",
		"gitlab-variable:" + h + "/instance/INSTANCE_URL",
		"gitlab-variable:" + h + "/project/7/DB_PASSWORD/production",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("variable keys = %v, want %v", keys, want)
	}
}

func TestTokenUsage(t *testing.T) {
	res := scanInstance(t, newFakeGitLab(t))
	used := map[string]bool{}
	for _, line := range res.lines {
		if usage, ok := line.(record.Usage); ok {
			used[usage.Key] = usage.LastUsedAt != nil
		}
	}
	if len(used) != 3 || !used["gitlab-token:"+res.host+"/1"] || used["gitlab-token:"+res.host+"/2"] {
		t.Errorf("usage = %v, want three tokens, only the first used", used)
	}
}

func TestOneUnreadableProjectLeavesVariablesPartial(t *testing.T) {
	f := newFakeGitLab(t)
	f.fail("/api/v4/projects/8/variables", http.StatusForbidden)
	got := scanInstance(t, f).coverage(t, UnitCIVariables)
	if got.Status != record.StatusPartial || got.Reason != "permission_missing" {
		t.Errorf("ci_variables = %+v, want partial", got)
	}
}

func TestTokensNeedTheMachineUsers(t *testing.T) {
	f := newFakeGitLab(t)
	f.fail("/api/v4/users", http.StatusForbidden)
	res := scanInstance(t, f)
	for _, unit := range []string{UnitMachineUsers, UnitAccessTokens} {
		if got := res.coverage(t, unit).Status; got != record.StatusSkipped {
			t.Errorf("%s = %s, want skipped: holders cannot be told apart", unit, got)
		}
	}
	if got := res.coverage(t, UnitTokenUsage).Status; got != record.StatusComplete {
		t.Errorf("token_usage = %s, want complete", got)
	}
}

func TestThrottlingIsReported(t *testing.T) {
	f := newFakeGitLab(t)
	f.fail("/api/v4/deploy_tokens", http.StatusTooManyRequests)
	got := scanInstance(t, f).coverage(t, UnitDeployTokens)
	if got.Status != record.StatusFailed || got.Reason != "throttled" {
		t.Errorf("deploy_tokens = %+v, want failed as throttled", got)
	}
}

func TestNextLinkOutsideTheInstanceIsRefused(t *testing.T) {
	f := newFakeGitLab(t)
	f.foreignNext = true
	res := scanInstance(t, f)
	if got := res.coverage(t, UnitMachineUsers); got.Status != record.StatusPartial {
		t.Errorf("machine_users = %+v, want partial after refusing the link", got)
	}
	if f.attackerCalled != 0 {
		t.Errorf("the connector followed a next link elsewhere %d times", f.attackerCalled)
	}
}

func TestURLMustBeHTTPS(t *testing.T) {
	for address, valid := range map[string]bool{
		"https://gitlab.example.test":                                  true,
		"https://example.test/gitlab/":                                 true,
		"http://gitlab.example.test":                                   false,
		"https://gitlab.example.test?x=1":                              false,
		"gitlab.example.test":                                          false,
		"https://u:SECRET-VALUE-MUST-NEVER-APPEAR@gitlab.example.test": false,
		"https://gitlab.example.test/#x":                               false,
	} {
		if _, err := baseURL(address); (err == nil) != valid {
			t.Errorf("baseURL(%q) error = %v, want valid %v", address, err, valid)
		}
	}
}

// Only a 403 can be fixed with another token scope. A 401 means GitLab refused
// the token.
func TestCheckPredictsEachUnit(t *testing.T) {
	for status, wantDetail := range map[int]string{
		http.StatusForbidden:    "read_api scope",
		http.StatusUnauthorized: "did not accept the token",
	} {
		f := newFakeGitLab(t)
		f.fail("/api/v4/deploy_keys", status)
		predictions, err := testConnector().Check(context.Background(), sdk.Request{
			Config: testConfig(f), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		for _, p := range predictions {
			want := sdk.AccessSufficient
			refused := p.Unit == instance(UnitDeployKeys)
			if refused {
				want = sdk.AccessInsufficient
			}
			if p.Access != want || refused && !strings.Contains(p.Detail, wantDetail) {
				t.Errorf("HTTP %d: %s = %+v, want %s naming %q",
					status, p.Unit, p, want, wantDetail)
			}
		}
	}
}

// A scope with no variables still counts as read, so one refused project leaves
// the unit partial, not skipped.
func TestEmptyScopesCountAsRead(t *testing.T) {
	f := newFakeGitLab(t)
	for _, path := range []string{
		"/api/v4/admin/ci/variables", "/api/v4/groups/2/variables", "/api/v4/projects/7/variables",
	} {
		f.fixture[path] = [][]json.RawMessage{{}}
	}
	f.fail("/api/v4/projects/8/variables", http.StatusForbidden)
	got := scanInstance(t, f).coverage(t, UnitCIVariables)
	if got.Status != record.StatusPartial {
		t.Errorf("ci_variables = %+v, want partial", got)
	}
}

func TestExpiredDeployKeyIsInactive(t *testing.T) {
	now := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	s := &scan{host: "gitlab.example", now: func() time.Time { return now }}
	for expiresAt, want := range map[string]record.CredentialState{
		"":                         record.CredentialActive,
		"2027-01-01T00:00:00.000Z": record.CredentialActive,
		"2026-10-01T00:00:00.000Z": record.CredentialInactive,
		"2026-10-21":               record.CredentialInactive,
	} {
		got := s.deployKeyCredential(deployKey{ID: 1, ExpiresAt: expiresAt}, projectLink{ID: 2}, "read")
		if got.State != want {
			t.Errorf("expires_at %q: state = %s, want %s", expiresAt, got.State, want)
		}
	}
}

func TestMachineUsersAreRetriedByLaterUnits(t *testing.T) {
	f := newFakeGitLab(t)
	f.failFirst("/api/v4/users", http.StatusServiceUnavailable, 5)
	res := scanInstance(t, f)
	if got := res.coverage(t, UnitMachineUsers); got.Status == record.StatusComplete {
		t.Errorf("machine_users = %+v, want the failed list to fail it", got)
	}
	if got := res.coverage(t, UnitAccessTokens); got.Status != record.StatusComplete {
		t.Errorf("access_tokens = %+v, want complete once the list succeeds", got)
	}
}

// An escaped character, such as %2F, is part of a name and does not split the
// path.
func TestURLKeepsAnEscapedPath(t *testing.T) {
	base, err := baseURL("https://example.test/a%2Fb%3Fc/")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := base.String(), "https://example.test/a%2Fb%3Fc"; got != want {
		t.Errorf("base = %q, want %q", got, want)
	}
}
