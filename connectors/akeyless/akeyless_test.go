package akeyless

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/conformance"
	"github.com/ilunesec/ilune/sdk/fetch"
)

func testConnector() *Connector {
	return &Connector{sleep: func(context.Context, time.Duration) error { return nil }}
}

func testConfig(f *fakeAkeyless) map[string]string {
	return map[string]string{configAPIURL: f.server.URL}
}

type scanResult struct {
	err   error
	raw   string
	lines []record.Line
}

func scanAccount(t *testing.T, f *fakeAkeyless) scanResult {
	t.Helper()
	var out bytes.Buffer
	var res scanResult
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
	f := newFakeAkeyless(t)
	conformance.Run(t, conformance.Fixture{
		Setup: func(*testing.T) (sdk.Connector, *http.Client) {
			return testConnector(), f.server.Client()
		},
		Config: testConfig(f),
	})
}

func TestScanReadsTheAccount(t *testing.T) {
	res := scanAccount(t, newFakeAkeyless(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	if strings.Contains(res.raw, "SECRET-VALUE-MUST-NEVER-APPEAR") {
		t.Fatal("a description, tag or public value reached the output")
	}
	for _, unit := range []string{UnitAuthMethods, UnitItems, UnitRoleRules} {
		if got := res.coverage(t, unit).Status; got != record.StatusComplete {
			t.Errorf("%s = %s, want complete", unit, got)
		}
	}
	var methods, items, grants []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.Identity:
			methods = append(methods, typed.DisplayName+" "+typed.Attributes["auth_type"].(string))
		case record.SecretEntry:
			items = append(items, typed.DisplayName+" "+string(typed.Class)+" "+string(typed.State))
		case record.Relationship:
			grants = append(grants, typed.From.Key+" "+typed.To.DisplayName+" "+
				map[bool]string{true: "high", false: "low"}[typed.Attributes["privileged"] == true])
		}
	}
	slices.Sort(methods)
	slices.Sort(items)
	slices.Sort(grants)
	check := func(what string, got, want []string) {
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	check("auth methods", methods, []string{"/apps/billing api_key", "/ci/github jwt"})
	check("items", items, []string{
		"/prod/db-password secret active", "/prod/old-key key inactive",
		"/prod/tls certificate active",
	})
	check("grants", grants, []string{
		"akeyless-auth:127.0.0.1/p-key1 /audit/* low", "akeyless-auth:127.0.0.1/p-key1 /prod/* high",
		"akeyless-auth:127.0.0.1/p-key1 /prod/root/* low",
	})
}

// The item list has no expiry dates. Recording "never expires" would raise a
// secret_no_expiry finding on every item.
func TestItemExpiryIsUnknown(t *testing.T) {
	res := scanAccount(t, newFakeAkeyless(t))
	if res.err != nil {
		t.Fatalf("scan: %v", res.err)
	}
	entries := 0
	for _, line := range res.lines {
		entry, ok := line.(record.SecretEntry)
		if !ok {
			continue
		}
		entries++
		if entry.Expiry != record.ExpiryUnknown {
			t.Errorf("%s (%s) expiry = %q, want %q",
				entry.DisplayName, entry.Class, entry.Expiry, record.ExpiryUnknown)
		}
	}
	if entries != 3 {
		t.Errorf("%d items recorded, want 3", entries)
	}
}

// In Akeyless, deny overrides every other capability of a rule, in any order.
func TestDenyRulesAreNotPrivileged(t *testing.T) {
	for _, tc := range []struct {
		capabilities []string
		want         bool
	}{
		{[]string{"read"}, true},
		{[]string{"list", "read"}, true},
		{[]string{"create", "update"}, true},
		{[]string{"list"}, false},
		{[]string{"deny"}, false},
		{[]string{"deny", "read"}, false},
		{[]string{"read", "deny"}, false},
		{[]string{"list", "deny", "delete"}, false},
		{nil, false},
	} {
		if got := privileged(tc.capabilities); got != tc.want {
			t.Errorf("privileged(%v) = %v, want %v", tc.capabilities, got, tc.want)
		}
	}
}

// loopItems makes the item list loop. Page 1 links to page next[0], page 2 to
// next[1], and so on.
func loopItems(t *testing.T, f *fakeAkeyless, next ...string) {
	t.Helper()
	pages := make([]json.RawMessage, len(next))
	for i, token := range next {
		page, err := json.Marshal(map[string]any{
			"items": []map[string]any{{
				"item_name": fmt.Sprintf("/loop/%d", i+1), "item_type": "STATIC_SECRET",
			}},
			"next_page": token,
		})
		if err != nil {
			t.Fatal(err)
		}
		pages[i] = page
	}
	f.fixture[listItems] = pages
}

// The scan must stop before it asks for the same page again.
func TestARepeatedTokenFailsTheUnit(t *testing.T) {
	for name, tc := range map[string]struct {
		next     []string
		requests int
	}{
		"a page that names itself":       {[]string{"page-2", "page-2"}, 2},
		"two pages that name each other": {[]string{"page-2", "page-3", "page-2"}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAkeyless(t)
			loopItems(t, f, tc.next...)
			res := scanAccount(t, f)
			if res.err != nil {
				t.Fatalf("scan: %v", res.err)
			}
			got := res.coverage(t, UnitItems)
			if got.Status != record.StatusPartial || got.Reason != fetch.ReasonProviderError {
				t.Errorf("items = %+v, want partial with %s", got, fetch.ReasonProviderError)
			}
			if n := f.requestsTo(listItems); n != tc.requests {
				t.Errorf("%d requests to %s, want %d", n, listItems, tc.requests)
			}
			if got := res.coverage(t, UnitAuthMethods).Status; got != record.StatusComplete {
				t.Errorf("auth_methods = %s, want complete", got)
			}
		})
	}
}

// The error must not show the token, because the token comes from Akeyless.
func TestARepeatedTokenErrorNamesNoToken(t *testing.T) {
	f := newFakeAkeyless(t)
	loopItems(t, f, "page-2", "page-2")
	s, err := testConnector().newScan(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = list(s, listItems, func(p itemPage) string { return p.NextPage },
		func(itemPage) error { return nil })
	if err == nil {
		t.Fatal("a looping list ended without an error")
	}
	if msg := err.Error(); !strings.Contains(msg, listItems) || !strings.Contains(msg, "loop") ||
		strings.Contains(msg, "page-2") {
		t.Errorf("error = %q, want the list and the loop named and no token", msg)
	}
}

func TestRefusedListsAreReported(t *testing.T) {
	f := newFakeAkeyless(t)
	f.fail(listRoles, http.StatusForbidden)
	f.fail(listItems, http.StatusTooManyRequests)
	res := scanAccount(t, f)
	if got := res.coverage(t, UnitRoleRules); got.Status != record.StatusSkipped {
		t.Errorf("role_rules = %+v, want skipped", got)
	}
	if got := res.coverage(t, UnitItems); got.Reason != "throttled" {
		t.Errorf("items = %+v, want throttled", got)
	}
}

func TestAPIURLIsChecked(t *testing.T) {
	_, err := testConnector().newScan(context.Background(),
		sdk.Request{Config: map[string]string{configAPIURL: "http://api.akeyless.io"}})
	if err == nil {
		t.Error("a plain http address was accepted")
	}
}

func TestCheckPredictsEachUnit(t *testing.T) {
	f := newFakeAkeyless(t)
	f.fail(listRoles, http.StatusForbidden)
	predictions, err := testConnector().Check(context.Background(), sdk.Request{
		Config: testConfig(f), HTTP: f.server.Client(),
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, p := range predictions {
		want := sdk.AccessSufficient
		if p.Unit == instance(UnitRoleRules) {
			want = sdk.AccessInsufficient
		}
		if p.Access != want {
			t.Errorf("%s = %s, want %s", p.Unit, p.Access, want)
		}
	}
	for _, path := range []string{listAuthMethods, listItems, listRoles} {
		if n := f.requestsTo(path); n != 1 {
			t.Errorf("Check sent %d requests to %s, want 1", n, path)
		}
	}
}

// Akeyless answers 401, not only 403, when a role rule is missing.
func TestCheckAsksForARoleOn401And403(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized} {
		const want = "list rules"
		f := newFakeAkeyless(t)
		f.fail(listRoles, status)
		predictions, err := testConnector().Check(context.Background(), sdk.Request{
			Config: testConfig(f), HTTP: f.server.Client(),
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		i := slices.IndexFunc(predictions, func(p sdk.Prediction) bool {
			return p.Unit == instance(UnitRoleRules)
		})
		if i < 0 {
			t.Fatalf("Check predicted nothing for %s", UnitRoleRules)
		}
		if got := predictions[i]; !strings.Contains(got.Detail, want) {
			t.Errorf("HTTP %d: %s detail = %q, want %q", status, got.Unit, got.Detail, want)
		}
	}
}

func TestOversizedRoleLeavesTheUnitPartial(t *testing.T) {
	f := newFakeAkeyless(t)
	methods := make([]map[string]string, 100)
	rules := make([]map[string]any, maxRolePairs/100+1)
	for i := range methods {
		methods[i] = map[string]string{
			"auth_method_name": fmt.Sprintf("/m%d", i), "auth_method_access_id": fmt.Sprintf("p-m%d", i),
		}
	}
	for i := range rules {
		rules[i] = map[string]any{
			"path": fmt.Sprintf("/p%d/*", i), "type": "item-rule", "capabilities": []string{"read"},
		}
	}
	var page struct {
		Roles []json.RawMessage `json:"roles"`
	}
	if err := json.Unmarshal(f.fixture[listRoles][0], &page); err != nil {
		t.Fatal(err)
	}
	huge, err := json.Marshal(map[string]any{
		"role_name": "huge", "rules": map[string]any{"path_rules": rules},
		"role_auth_methods_assoc": methods,
	})
	if err != nil {
		t.Fatal(err)
	}
	page.Roles = append([]json.RawMessage{huge}, page.Roles...)
	if f.fixture[listRoles][0], err = json.Marshal(page); err != nil {
		t.Fatal(err)
	}
	res := scanAccount(t, f)
	got := res.coverage(t, UnitRoleRules)
	if got.Status != record.StatusPartial || got.Reason != fetch.ReasonLimitExceeded {
		t.Errorf("role_rules = %+v, want partial with %s", got, fetch.ReasonLimitExceeded)
	}
	if !strings.Contains(res.raw, `"code":"role_too_large"`) ||
		!strings.Contains(res.raw, "role huge") {
		t.Error("no warning names the oversized role")
	}
	grants := 0
	for _, line := range res.lines {
		relationship, ok := line.(record.Relationship)
		if !ok {
			continue
		}
		if strings.Contains(relationship.Key, "/huge/") {
			t.Fatalf("the oversized role's grant %s was recorded", relationship.Key)
		}
		if strings.Contains(relationship.Key, "/prod-reader/") {
			grants++
		}
	}
	if grants == 0 {
		t.Error("the role after the oversized one was not read")
	}
}

func TestRulePathsCannotCollide(t *testing.T) {
	if got := rulePath(pathRule{Type: "item-rule", Path: "/prod/*"}); got != "item-rule/prod/*" {
		t.Errorf("rulePath = %q, want item-rule/prod/*", got)
	}
	a := rulePath(pathRule{Type: "item-rule", Path: "x"})
	b := rulePath(pathRule{Type: "item-rul", Path: "ex"})
	if a == b {
		t.Errorf("two rules share the path key %q", a)
	}
}

func TestItemClasses(t *testing.T) {
	for itemType, want := range map[string]record.EntryClass{
		"STATIC_SECRET": record.ClassSecret, "DYNAMIC_SECRET": record.ClassSecret,
		"ROTATED_SECRET": record.ClassSecret, "AES256GCM": record.ClassKey,
		"RSA2048": record.ClassKey, "EC256": record.ClassKey, "GPG": record.ClassKey,
		"CLASSIC_KEY": record.ClassKey, "CERTIFICATE": record.ClassCertificate,
	} {
		if got := classOf(itemType); got != want {
			t.Errorf("classOf(%q) = %q, want %q", itemType, got, want)
		}
	}
}
