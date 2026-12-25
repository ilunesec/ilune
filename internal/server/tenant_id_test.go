package server_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/sdk"
)

// tenantKeyedMetadata is the fake integration with the given ID. Its identity
// keys include the tenant, so the tenant ID rule applies.
func tenantKeyedMetadata(id string) sdk.Metadata {
	meta := fakeMetadata()
	meta.ID = id
	meta.Namespaces = []string{id + "-test"}
	return meta
}

// A source that the scanner would refuse is refused when it is created, with
// the message that ilune validate gives. The message does not repeat the value.
func TestCreateSourceRefusesANonGUIDTenantID(t *testing.T) {
	f := newFixture(t)
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access,
		Connectors: []sdk.Metadata{
			fakeMetadata(), tenantKeyedMetadata("entra"), tenantKeyedMetadata("azure"),
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	f.becomeAdmin()
	const notTenant = "tenant_id must be the tenant ID, a GUID such as"
	refused := []struct{ integration, tenant, want string }{
		{"entra", "contoso.onmicrosoft.com", notTenant},
		{"azure", "contoso.onmicrosoft.com", notTenant},
		{"entra", "aaaaaaaa-1111-4bcd-8ef0-11111111111", notTenant},
		{"azure", "", "tenant_id is required"},
	}
	for _, tt := range refused {
		res := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
			map[string]any{
				"name": "refused", "integration": tt.integration,
				"config": map[string]string{"tenant_id": tt.tenant},
			})
		if !strings.Contains(res.raw, tt.want) {
			t.Errorf("%s %q: body %s, want %q", tt.integration, tt.tenant, res.raw, tt.want)
		}
		if tt.tenant != "" && strings.Contains(res.raw, tt.tenant) {
			t.Errorf("%s %q: body %s repeats the value", tt.integration, tt.tenant, res.raw)
		}
		// The web app splits problems at "; ", so one problem must not hold it.
		if strings.Contains(res.raw, "; ") {
			t.Errorf("%s %q: body %s splits one problem in two", tt.integration, tt.tenant, res.raw)
		}
	}
	accepted := []struct{ integration, tenant string }{
		{"entra", "aaaaaaaa-1111-4bcd-8ef0-111111111111"},
		{"azure", "BBBBBBBB-1111-4BCD-8EF0-111111111111"},
		{"fake", "contoso.onmicrosoft.com"},
	}
	for _, tt := range accepted {
		f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
			map[string]any{
				"name": tt.integration + "-source", "integration": tt.integration,
				"config": map[string]string{"tenant_id": tt.tenant},
			})
	}
}

// A wrong subscription ID is refused, and the message names it. Spaces around
// commas are allowed. An empty value means all subscriptions.
func TestCreateSourceRefusesANonGUIDSubscription(t *testing.T) {
	f := newFixture(t)
	azure := tenantKeyedMetadata("azure")
	azure.Config = append(azure.Config, sdk.ConfigField{Name: "subscriptions", List: true})
	f.handler = mustNew(t, server.Config{
		Database: f.access.Store, Access: f.access, Connectors: []sdk.Metadata{azure},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	f.becomeAdmin()
	const tenant = "aaaaaaaa-1111-4bcd-8ef0-111111111111"
	const other = "BBBBBBBB-1111-4BCD-8EF0-111111111111"
	refused := map[string]string{
		"sub-one":              `subscriptions lists \"sub-one\", which is not a subscription ID`,
		tenant + ", also bad":  `subscriptions lists \"also bad\"`,
		"{" + tenant + "}":     `subscriptions lists \"{` + tenant + `}\"`,
		tenant + "1, " + other: `subscriptions lists \"` + tenant + `1\"`,
		tenant + "; " + other:  "subscriptions must separate subscription IDs with commas",
	}
	for subscriptions, want := range refused {
		res := f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken,
			map[string]any{
				"name": "refused", "integration": "azure",
				"config": map[string]string{"tenant_id": tenant, "subscriptions": subscriptions},
			})
		if !strings.Contains(res.raw, want) {
			t.Errorf("%q: body %s, want %s", subscriptions, res.raw, want)
		}
		// The web app splits problems at "; ", so one problem must not hold it.
		if strings.Contains(res.raw, "; ") {
			t.Errorf("%q: body %s splits one problem in two", subscriptions, res.raw)
		}
	}
	accepted := []string{"", tenant, " " + tenant + " ,  " + other + " ", tenant + ","}
	for i, subscriptions := range accepted {
		f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
			map[string]any{
				"name": fmt.Sprintf("azure-%d", i), "integration": "azure",
				"config": map[string]string{
					// Sources of one tenant with the same subscriptions are one system.
					"tenant_id":     fmt.Sprintf("cccccccc-1111-4bcd-8ef0-%012d", i),
					"subscriptions": subscriptions,
				},
			})
	}
}
