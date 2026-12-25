package github

import (
	"bufio"
	"bytes"
	"context"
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
	return &Connector{sleep: func(context.Context, time.Duration) error { return nil }}
}

func testConfig(f *fakeGitHub) map[string]string {
	return map[string]string{configOrganization: "acme", configAPIURL: f.server.URL}
}

type scanResult struct {
	err   error
	raw   string
	host  string
	lines []record.Line
}

func scanOrg(t *testing.T, f *fakeGitHub) scanResult {
	t.Helper()
	var out bytes.Buffer
	res := scanResult{host: "127.0.0.1"}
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

func TestConformance(t *testing.T) {
	f := newFakeGitHub(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsTheOrganization(t *testing.T) {
	res := scanOrg(t, newFakeGitHub(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("an email or a public key reached the output")
	}
	for _, unit := range []string{
		UnitAppInstallations, UnitFineGrainedTokens, UnitTokenUsage, UnitActionsSecrets,
		UnitDeployKeys,
	} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	var installs, tokens, entries, keys []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.Identity:
			installs = append(installs, typed.DisplayName+" "+string(typed.SourceState))
		case record.Credential:
			if typed.Kind == record.CredentialToken {
				tokens = append(tokens, typed.Holder.DisplayName+" "+string(typed.State)+" "+typed.Expiry)
			} else {
				keys = append(keys, typed.Holder.DisplayName+" "+typed.Key)
			}
		case record.SecretEntry:
			entries = append(entries, typed.Key)
		}
	}
	slices.Sort(installs)
	slices.Sort(tokens)
	slices.Sort(entries)
	check := func(name string, got, want []string) {
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("installations", installs, []string{"deploy-bot enabled", "old-ci disabled"})
	check("tokens", tokens, []string{
		"ada active 2027-01-31T00:00:00Z", "grace inactive 2026-01-01T00:00:00Z",
	})
	check("secrets", entries, []string{
		"github-secret:127.0.0.1/org/acme/NPM_TOKEN",
		"github-secret:127.0.0.1/repo/101/DB_PASSWORD",
		"github-secret:127.0.0.1/repo/101/env/production/DEPLOY_TOKEN",
	})
	check("deploy keys", keys, []string{"acme/app github-deploy-key:127.0.0.1/101/5"})
}

func TestTokenPermissionsAreRecordedOnTheCredential(t *testing.T) {
	res := scanOrg(t, newFakeGitHub(t))
	for _, line := range res.lines {
		credential, ok := line.(record.Credential)
		if !ok || credential.Identifiers["token_id"] != "77" {
			continue
		}
		permissions, _ := credential.Attributes["permissions"].([]any)
		if len(permissions) != 2 || permissions[0] != "organization:members:read" ||
			permissions[1] != "repository:contents:write" ||
			credential.Holder.RefKind != record.RefHuman {
			t.Errorf("token 77 = %+v", credential)
		}
		return
	}
	t.Fatal("token 77 is missing")
}

func TestOneUnreadableRepositoryLeavesSecretsPartial(t *testing.T) {
	f := newFakeGitHub(t)
	f.fail("/repos/acme/lib/actions/secrets", http.StatusForbidden)
	got := scanOrg(t, f).coverage(t, UnitActionsSecrets)
	if got.Status != record.StatusPartial || got.Reason != "permission_missing" {
		t.Errorf("actions_secrets = %+v, want partial", got)
	}
}

func TestRateLimitIsThrottlingNotAMissingPermission(t *testing.T) {
	f := newFakeGitHub(t)
	f.rateLimited["/orgs/acme/installations"] = true
	got := scanOrg(t, f).coverage(t, UnitAppInstallations)
	if got.Reason != "throttled" {
		t.Errorf("app_installations = %+v, want throttled", got)
	}
}

func TestOnlyGitHubAppsListTokens(t *testing.T) {
	f := newFakeGitHub(t)
	f.fail("/orgs/acme/personal-access-tokens", http.StatusForbidden)
	res := scanOrg(t, f)
	for _, unit := range []string{UnitFineGrainedTokens, UnitTokenUsage} {
		if got := res.coverage(t, unit).Status; got != record.StatusSkipped {
			t.Errorf("%s = %s, want skipped", unit, got)
		}
	}
}

func TestConfigIsChecked(t *testing.T) {
	for _, config := range []map[string]string{
		{configOrganization: "acme/../x"},
		{configOrganization: "acme", configAPIURL: "http://api.github.com"},
	} {
		_, err := testConnector().newScan(context.Background(), sdk.Request{Config: config})
		if err == nil {
			t.Errorf("config %v was accepted", config)
		}
	}
}

// A 403 or 404 can be fixed with App permissions. A 401 means GitHub refused
// the credential.
func TestCheckPredictsEachUnit(t *testing.T) {
	for status, wantDetail := range map[int]string{
		http.StatusForbidden:    "read permissions",
		http.StatusUnauthorized: "did not accept the credential",
	} {
		f := newFakeGitHub(t)
		f.fail("/orgs/acme/personal-access-tokens", status)
		predictions, err := testConnector().Check(context.Background(), sdk.Request{
			Config: testConfig(f), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		for _, p := range predictions {
			want := sdk.AccessSufficient
			refused := p.Unit == instance(UnitFineGrainedTokens) ||
				p.Unit == instance(UnitTokenUsage)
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

func TestCheckProbesARepositorysDeployKeys(t *testing.T) {
	f := newFakeGitHub(t)
	f.fail("/repos/acme/app/keys", http.StatusNotFound)
	predictions, err := testConnector().Check(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		if p.Unit == instance(UnitDeployKeys) && p.Access != sdk.AccessInsufficient {
			t.Errorf("%s = %s, want insufficient when the keys list is refused", p.Unit, p.Access)
		}
	}
}

func TestNextLinkOutsideTheAPIIsRefused(t *testing.T) {
	f := newFakeGitHub(t)
	f.foreignNext = true
	if got := scanOrg(t, f).coverage(t, UnitAppInstallations); got.Status != record.StatusPartial {
		t.Errorf("app_installations = %+v, want partial after refusing the link", got)
	}
	if f.attackerCalled != 0 {
		t.Errorf("the connector followed a next link elsewhere %d times", f.attackerCalled)
	}
}

func TestRepositoryListIsRetriedByLaterUnits(t *testing.T) {
	f := newFakeGitHub(t)
	f.failFirst("/orgs/acme/repos", http.StatusServiceUnavailable, 5)
	res := scanOrg(t, f)
	if got := res.coverage(t, UnitActionsSecrets); got.Status == record.StatusComplete {
		t.Errorf("actions_secrets = %+v, want the failed list to fail it", got)
	}
	if got := res.coverage(t, UnitDeployKeys); got.Status != record.StatusComplete {
		t.Errorf("deploy_keys = %+v, want complete once the list succeeds", got)
	}
}

// The two token units read the same list, so a scan reads it only once.
func TestTokensAreListedOnce(t *testing.T) {
	f := newFakeGitHub(t)
	res := scanOrg(t, f)
	for _, unit := range []string{UnitFineGrainedTokens, UnitTokenUsage} {
		if got := res.coverage(t, unit); got.Status != record.StatusComplete {
			t.Errorf("%s = %+v, want complete", unit, got)
		}
	}
	if n := f.listingsOf("/orgs/acme/personal-access-tokens"); n != 1 {
		t.Errorf("token list listed %d times, want once", n)
	}
}

func TestTokenListIsRetriedByTheUsageUnit(t *testing.T) {
	f := newFakeGitHub(t)
	f.failFirst("/orgs/acme/personal-access-tokens", http.StatusServiceUnavailable, 5)
	res := scanOrg(t, f)
	if got := res.coverage(t, UnitFineGrainedTokens); got.Status == record.StatusComplete {
		t.Errorf("fine_grained_tokens = %+v, want the failed list to fail it", got)
	}
	if got := res.coverage(t, UnitTokenUsage); got.Status != record.StatusComplete {
		t.Errorf("token_usage = %+v, want complete once the list succeeds", got)
	}
}
