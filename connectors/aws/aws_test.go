package aws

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

const testAccount = "111122223333"

func testConnector(f *fakeSecretsManager) *Connector {
	return &Connector{
		endpoint: f.endpoint, sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func testConfig() map[string]string {
	return map[string]string{configAccountID: testAccount, configRegions: "eu-west-1, us-east-1"}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanAccount(t *testing.T, f *fakeSecretsManager, config map[string]string) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
	_, res.err = discovery.Run(context.Background(), discovery.Scan{
		Connector: testConnector(f), Config: config, HTTP: f.server.Client(),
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

func (r scanResult) entries() map[string]record.SecretEntry {
	out := map[string]record.SecretEntry{}
	for _, line := range r.lines {
		if entry, ok := line.(record.SecretEntry); ok {
			out[entry.Key] = entry
		}
	}
	return out
}

func TestConformance(t *testing.T) {
	f := newFakeSecretsManager(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(f), f.server.Client()
		},
		Config: testConfig(),
	})
}

func TestScanListsEveryRegion(t *testing.T) {
	res := scanAccount(t, newFakeSecretsManager(t), testConfig())
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("a value, description or tag reached the output")
	}
	for _, unit := range []string{UnitSecrets, UnitSecretAccess} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	entries := res.entries()
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4 (both pages, both regions)", len(entries))
	}
	db := entries["aws-secret:arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf"]
	if db.DisplayName != "prod/db" || db.State != record.CredentialActive ||
		db.Store.Key != "aws-secretsmanager:111122223333/eu-west-1" ||
		db.Attributes["rotation_enabled"] != true ||
		db.Attributes["next_rotation"] != "2026-02-01T00:00:00Z" ||
		!db.CreatedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 123000000, time.UTC)) {
		t.Errorf("prod/db = %+v", db)
	}
	old := entries["aws-secret:arn:aws:secretsmanager:eu-west-1:111122223333:secret:old-token-XyZ123"]
	if old.State != record.CredentialInactive {
		t.Errorf("a secret scheduled for deletion is %s, want inactive", old.State)
	}
}

func TestLastAccessIsUsage(t *testing.T) {
	res := scanAccount(t, newFakeSecretsManager(t), testConfig())
	var read []string
	for _, line := range res.lines {
		if usage, ok := line.(record.Usage); ok && usage.LastUsedAt != nil {
			read = append(read, usage.Key+" "+usage.LastUsedAt.Format(time.DateOnly))
		}
	}
	want := []string{
		"aws-secret:arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf 2025-10-20",
	}
	if !slices.Equal(read, want) {
		t.Errorf("read secrets = %v, want %v", read, want)
	}
}

func TestAWSErrorTypesAreClassified(t *testing.T) {
	for errorType, want := range map[string]record.Assertion{
		"AccessDeniedException": {Status: record.StatusPartial, Reason: "permission_missing"},
		"com.amazonaws.secretsmanager#ThrottlingException": {
			Status: record.StatusPartial, Reason: "throttled",
		},
		"InternalServiceError": {Status: record.StatusPartial, Reason: "provider_error"},
	} {
		f := newFakeSecretsManager(t)
		f.fail("us-east-1", errorType)
		got := scanAccount(t, f, testConfig()).coverage(t, UnitSecrets)
		if got.Status != want.Status || got.Reason != want.Reason {
			t.Errorf("%s: secrets = %+v, want %+v", errorType, got, want)
		}
	}
}

func TestEveryRegionRefusedSkipsTheUnit(t *testing.T) {
	f := newFakeSecretsManager(t)
	f.fail("eu-west-1", "AccessDeniedException")
	f.fail("us-east-1", "UnrecognizedClientException")
	got := scanAccount(t, f, testConfig()).coverage(t, UnitSecrets)
	if got.Status != record.StatusSkipped {
		t.Errorf("secrets = %+v, want skipped", got)
	}
}

func TestSecretsOfAnotherAccountAreRefused(t *testing.T) {
	config := testConfig()
	config[configAccountID] = "999999999999"
	got := scanAccount(t, newFakeSecretsManager(t), config).coverage(t, UnitSecrets)
	if got.Status == record.StatusComplete || got.Reason != "provider_error" {
		t.Errorf("secrets = %+v, want a failure for the wrong account", got)
	}
}

func TestConfigIsChecked(t *testing.T) {
	for _, config := range []map[string]string{
		{configAccountID: "1234", configRegions: "eu-west-1"},
		{configAccountID: testAccount, configRegions: "eu-west-1,../x"},
		{configAccountID: testAccount, configRegions: ""},
		{configAccountID: testAccount, configRegions: " , "},
	} {
		if _, err := parseConfig(config); err == nil {
			t.Errorf("config %v was accepted", config)
		}
	}
}

func TestRegionsReadAsAList(t *testing.T) {
	got, err := parseConfig(map[string]string{
		configAccountID: testAccount, configRegions: "EU-West-1, ,us-east-1,eu-west-1,",
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if want := []string{"eu-west-1", "us-east-1"}; !slices.Equal(got.regions, want) {
		t.Errorf("regions = %v, want %v", got.regions, want)
	}
}

// A refused action needs a policy. Refused credentials need checking, because
// no policy fixes them.
func TestCheckPredictsBothUnits(t *testing.T) {
	for errorType, want := range map[string]string{
		"AccessDeniedException":       listPermission,
		"UnrecognizedClientException": "did not accept the credentials",
		"ExpiredTokenException":       "did not accept the credentials",
	} {
		f := newFakeSecretsManager(t)
		f.fail("us-east-1", errorType)
		predictions, err := testConnector(f).Check(context.Background(), sdk.Request{
			Config: testConfig(), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if len(predictions) != 2 {
			t.Fatalf("predictions = %+v", predictions)
		}
		for _, p := range predictions {
			if p.Access != sdk.AccessInsufficient || !strings.Contains(p.Detail, want) {
				t.Errorf("%s: %s = %+v, want insufficient naming %q", errorType, p.Unit, p, want)
			}
		}
	}
}

func TestAccountErrorQuotesNoSecretName(t *testing.T) {
	s := &scan{settings: settings{account: testAccount}}
	const arn = "arn:aws:secretsmanager:eu-west-1:999999999999:secret:prod/billing-db-AbCdEf"
	err := s.checkAccount(arn)
	if err == nil || strings.Contains(err.Error(), "billing-db") ||
		strings.Contains(err.Error(), "999") {
		t.Errorf("checkAccount error = %v, want one naming only the configured account", err)
	}
}
