package signin_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/signin"
)

const (
	issuer   = "https://ilune.example.test/dex"
	redirect = issuer + "/callback"
	// secret must reach Dex and never come back.
	secret = "SENTINEL-secret-value"
)

type fakeDex struct {
	connectors []dexadmin.Connector
	deleted    []string
}

func (f *fakeDex) Connectors(context.Context) ([]dexadmin.Connector, error) {
	return append([]dexadmin.Connector(nil), f.connectors...), nil
}

func (f *fakeDex) CreateConnector(_ context.Context, c dexadmin.Connector) error {
	f.connectors = append(f.connectors, c)
	return nil
}

func (f *fakeDex) UpdateConnector(_ context.Context, c dexadmin.Connector) error {
	for i := range f.connectors {
		if f.connectors[i].ID == c.ID {
			c.Type = f.connectors[i].Type
			f.connectors[i] = c
			return nil
		}
	}
	return dexadmin.ErrConnectorNotFound
}

func (f *fakeDex) DeleteConnector(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	for i := range f.connectors {
		if f.connectors[i].ID == id {
			f.connectors = append(f.connectors[:i], f.connectors[i+1:]...)
			return nil
		}
	}
	return dexadmin.ErrConnectorNotFound
}

func (f *fakeDex) config(t *testing.T, id string) map[string]any {
	t.Helper()
	for _, c := range f.connectors {
		if c.ID == id {
			var config map[string]any
			if err := json.Unmarshal(c.Config, &config); err != nil {
				t.Fatalf("connector %s config: %v", id, err)
			}
			return config
		}
	}
	t.Fatalf("no connector %s", id)
	return nil
}

type settings = signin.Settings

func newService() (*signin.Service, *fakeDex) {
	dex := &fakeDex{connectors: []dexadmin.Connector{{ID: "local", Type: "local", Name: "Email"}}}
	return &signin.Service{Dex: dex, Issuer: issuer + "/"}, dex
}

// The returned provider says that it has a secret, but does not include it.
func TestCreateWritesOnlyTheAllowedSettings(t *testing.T) {
	tests := []struct {
		settings signin.Settings
		dexType  string
		want     map[string]any
	}{
		{
			signin.Settings{
				Type: signin.TypeEntra, Name: "Contoso", ClientID: "app-1",
				ClientSecret: secret, TenantID: "11111111-2222-4333-8444-555555555555",
			},
			"microsoft",
			map[string]any{
				"clientID": "app-1", "clientSecret": secret, "redirectURI": redirect,
				"tenant": "11111111-2222-4333-8444-555555555555",
			},
		},
		{
			signin.Settings{
				Type: signin.TypeGoogle, Name: "Acme", ClientID: "g.apps",
				ClientSecret: secret, HostedDomains: []string{"Acme.COM"},
			},
			"google",
			map[string]any{
				"clientID": "g.apps", "clientSecret": secret, "redirectURI": redirect,
				"hostedDomains": []any{"acme.com"},
			},
		},
		{
			signin.Settings{
				Type: signin.TypeGitHub, Name: "GitHub", ClientID: "Ov23li",
				ClientSecret: secret, Orgs: []string{"acme", "acme-labs"},
			},
			"github",
			map[string]any{
				"clientID": "Ov23li", "clientSecret": secret, "redirectURI": redirect,
				"orgs": []any{map[string]any{"name": "acme"}, map[string]any{"name": "acme-labs"}},
			},
		},
		{
			signin.Settings{
				Type: signin.TypeOIDC, Name: "Okta", ClientID: "0oa1",
				ClientSecret: secret, Issuer: "https://acme.okta.com",
			},
			"oidc",
			map[string]any{
				"issuer": "https://acme.okta.com", "clientID": "0oa1",
				"clientSecret": secret, "redirectURI": redirect,
			},
		},
		{
			signin.Settings{
				Type: signin.TypeOIDC, Name: "Keycloak", ClientID: "ilune",
				Issuer: "https://id.example.test/realms/acme",
			},
			"oidc",
			map[string]any{
				"issuer": "https://id.example.test/realms/acme", "clientID": "ilune",
				"redirectURI": redirect, "basicAuthUnsupported": true,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.settings.Name, func(t *testing.T) {
			service, dex := newService()
			provider, err := service.Create(context.Background(), tt.settings)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if !strings.HasPrefix(provider.ID, "ilune-"+string(tt.settings.Type)+"-") ||
				provider.ReadOnly || provider.HasSecret != (tt.settings.ClientSecret != "") {
				t.Errorf("provider = %+v", provider)
			}
			if got := dex.config(t, provider.ID); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Dex config = %v, want %v", got, tt.want)
			}
			if got := dex.connectors[1].Type; got != tt.dexType {
				t.Errorf("Dex type = %q, want %q", got, tt.dexType)
			}
		})
	}
}

func TestCreateRefusesInvalidSettings(t *testing.T) {
	e := func(change func(*settings)) signin.Settings {
		s := signin.Settings{
			Type: signin.TypeEntra, Name: "Contoso", ClientID: "app-1",
			ClientSecret: secret, TenantID: "contoso.onmicrosoft.com",
		}
		change(&s)
		return s
	}
	tests := map[string]struct {
		settings signin.Settings
		want     string
	}{
		"unknown type":       {e(func(s *settings) { s.Type = "saml" }), "unknown type"},
		"local accounts":     {e(func(s *settings) { s.Type = "local" }), "cannot be added"},
		"no name":            {e(func(s *settings) { s.Name = "  " }), "name"},
		"long name":          {e(func(s *settings) { s.Name = strings.Repeat("n", 65) }), "name"},
		"control in name":    {e(func(s *settings) { s.Name = "a\x1b[31m" }), "name"},
		"no client ID":       {e(func(s *settings) { s.ClientID = "" }), "client_id"},
		"space in client ID": {e(func(s *settings) { s.ClientID = "a b" }), "client_id"},
		"no secret": {
			e(func(s *settings) { s.ClientSecret = "" }),
			"client_secret is required",
		},
		"secret with a space": {
			e(func(s *settings) { s.ClientSecret = secret + " x" }),
			"client_secret",
		},
		"common tenant": {e(func(s *settings) { s.TenantID = "common" }), "any Microsoft account"},
		"organizations tenant": {
			e(func(s *settings) { s.TenantID = "Organizations" }),
			"any Microsoft account",
		},
		"bad tenant":    {e(func(s *settings) { s.TenantID = "not a tenant" }), "tenant_id"},
		"orgs on entra": {e(func(s *settings) { s.Orgs = []string{"acme"} }), "orgs does not apply"},
		"google without domains": {
			signin.Settings{Type: signin.TypeGoogle, Name: "G", ClientID: "g", ClientSecret: secret},
			"hosted_domains must list",
		},
		"google bad domain": {
			signin.Settings{
				Type: signin.TypeGoogle, Name: "G", ClientID: "g", ClientSecret: secret,
				HostedDomains: []string{"acme"},
			},
			"hosted_domains[0]",
		},
		"github without orgs": {
			signin.Settings{Type: signin.TypeGitHub, Name: "G", ClientID: "g", ClientSecret: secret},
			"orgs must list",
		},
		"github bad org": {
			signin.Settings{
				Type: signin.TypeGitHub, Name: "G", ClientID: "g", ClientSecret: secret,
				Orgs: []string{"-acme"},
			},
			"orgs[0]",
		},
		"oidc over http": {
			signin.Settings{
				Type: signin.TypeOIDC, Name: "O", ClientID: "o",
				Issuer: "http://id.example.test",
			},
			"https issuer",
		},
		"oidc issuer with a query": {
			signin.Settings{
				Type: signin.TypeOIDC, Name: "O", ClientID: "o",
				Issuer: "https://id.example.test/?x=1",
			},
			"https issuer",
		},
		"oidc tenant": {
			signin.Settings{
				Type: signin.TypeOIDC, Name: "O", ClientID: "o",
				Issuer: "https://id.example.test", TenantID: "x",
			},
			"tenant_id does not apply",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			service, dex := newService()
			_, err := service.Create(context.Background(), tt.settings)
			if !errors.Is(err, signin.ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want ErrInvalid mentioning %q", err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("the error repeats the secret: %v", err)
			}
			if len(dex.connectors) != 1 {
				t.Errorf("an invalid provider reached Dex: %+v", dex.connectors[1:])
			}
		})
	}
}

func TestUpdateKeepsTheSecretUnlessGivenAnother(t *testing.T) {
	service, dex := newService()
	ctx := context.Background()
	settings := signin.Settings{
		Type: signin.TypeGitHub, Name: "GitHub", ClientID: "Ov23li",
		ClientSecret: secret, Orgs: []string{"acme"},
	}
	created, err := service.Create(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	settings.Name, settings.ClientSecret, settings.Orgs = "GitHub (Acme)", "", []string{"acme-2"}
	updated, err := service.Update(ctx, created.ID, settings)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	config := dex.config(t, created.ID)
	if config["clientSecret"] != secret || updated.Name != "GitHub (Acme)" ||
		!reflect.DeepEqual(updated.Orgs, []string{"acme-2"}) || !updated.HasSecret {
		t.Errorf("after an edit without a secret: Dex config %v, provider %+v", config, updated)
	}
	settings.ClientSecret = "new-secret"
	if _, err := service.Update(ctx, created.ID, settings); err != nil {
		t.Fatal(err)
	}
	if config := dex.config(t, created.ID); config["clientSecret"] != "new-secret" {
		t.Errorf("the new secret did not reach Dex: %v", config["clientSecret"])
	}
	settings.Type = signin.TypeGoogle
	if _, err := service.Update(ctx, created.ID, settings); !errors.Is(err, signin.ErrInvalid) {
		t.Errorf("changing the type: error = %v, want ErrInvalid", err)
	}
}

// Otherwise the secret would be sent to whoever runs the new issuer.
func TestUpdateNeedsTheSecretForANewIssuerOrApp(t *testing.T) {
	service, dex := newService()
	ctx := context.Background()
	settings := signin.Settings{
		Type: signin.TypeOIDC, Name: "Okta", ClientID: "0oa1",
		ClientSecret: secret, Issuer: "https://acme.okta.com",
	}
	created, err := service.Create(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*signin.Settings){
		"issuer":    func(s *signin.Settings) { s.Issuer = "https://attacker.example.test" },
		"client_id": func(s *signin.Settings) { s.ClientID = "0oa2" },
	} {
		edit := settings
		edit.ClientSecret = ""
		change(&edit)
		_, err := service.Update(ctx, created.ID, edit)
		if !errors.Is(err, signin.ErrInvalid) || !strings.Contains(err.Error(), "client_secret") {
			t.Errorf("%s changed without the secret: error = %v, want it refused", name, err)
		}
		config := dex.config(t, created.ID)
		if config["issuer"] != "https://acme.okta.com" || config["clientID"] != "0oa1" {
			t.Errorf("after the refused %s change Dex holds %v", name, config)
		}
	}
	edit := settings
	edit.Issuer, edit.ClientSecret = "https://acme.okta.com/oauth2/default", "new-secret"
	if _, err := service.Update(ctx, created.ID, edit); err != nil {
		t.Errorf("issuer changed with a new secret: %v", err)
	}
}

// The tenant decides where the secret is sent.
func TestUpdateNeedsTheSecretForANewEntraTenant(t *testing.T) {
	const tenantA, tenantB = "00000000-0000-0000-0000-00000000000a",
		"00000000-0000-0000-0000-00000000000b"
	service, dex := newService()
	ctx := context.Background()
	settings := signin.Settings{
		Type: signin.TypeEntra, Name: "Contoso", ClientID: "app-1",
		ClientSecret: secret, TenantID: tenantA,
	}
	created, err := service.Create(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	edit := settings
	edit.ClientSecret, edit.Name = "", "Contoso staff"
	if _, err := service.Update(ctx, created.ID, edit); err != nil {
		t.Fatalf("same tenant without the secret: %v", err)
	}
	if config := dex.config(t, created.ID); config["clientSecret"] != secret {
		t.Errorf("the secret was not kept for the same tenant: %v", config["clientSecret"])
	}
	edit.TenantID = tenantB
	_, err = service.Update(ctx, created.ID, edit)
	if !errors.Is(err, signin.ErrInvalid) || !strings.Contains(err.Error(), "client_secret") {
		t.Errorf("tenant changed without the secret: error = %v, want it refused", err)
	}
	if config := dex.config(t, created.ID); config["tenant"] != tenantA {
		t.Errorf("after the refused tenant change Dex holds %v", config)
	}
	edit.ClientSecret = "tenant-b-secret"
	updated, err := service.Update(ctx, created.ID, edit)
	if err != nil {
		t.Fatalf("tenant changed with a new secret: %v", err)
	}
	config := dex.config(t, created.ID)
	if config["tenant"] != tenantB || config["clientSecret"] != "tenant-b-secret" ||
		updated.TenantID != tenantB {
		t.Errorf("after the tenant change with a secret: Dex config %v, provider %+v",
			config, updated)
	}
}

func TestReadOnlyProviders(t *testing.T) {
	service, dex := newService()
	dex.connectors = append(dex.connectors,
		dexadmin.Connector{ID: "corp-saml", Type: "saml", Name: "Corp SAML", Config: []byte(`{}`)},
		dexadmin.Connector{
			ID: "github", Type: "github", Name: "From Dex's file",
			Config: []byte(`{"clientID":"a","clientSecret":"s","orgs":[{"name":"acme"}]}`),
		},
		dexadmin.Connector{
			ID: "ilune-entra-1", Type: "microsoft", Name: "Tampered",
			Config: []byte(`{"clientID":"a","clientSecret":"s","tenant":"t",` +
				`"clientAssertion":"/etc/dex/grpc/dex.key"}`),
		},
		dexadmin.Connector{
			ID: "ilune-github-2", Type: "github", Name: "Acme",
			Config: []byte(`{"clientID":"a","clientSecret":"` + secret + `","orgs":[{"name":"acme"}]}`),
		},
	)
	listed, err := service.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]signin.Provider{}
	for _, p := range listed {
		got[p.ID] = p
	}
	if p := got["local"]; p.Type != signin.TypeLocal || !p.ReadOnly {
		t.Errorf("local = %+v, want read-only local accounts", p)
	}
	for _, id := range []string{"corp-saml", "github", "ilune-entra-1"} {
		if p := got[id]; p.Type != signin.TypeOther || !p.ReadOnly || p.ClientID != "" {
			t.Errorf("%s = %+v, want read-only and undescribed", id, p)
		}
	}
	if p := got["ilune-github-2"]; p.ReadOnly || !p.HasSecret || p.Orgs[0] != "acme" {
		t.Errorf("ilune-github-2 = %+v, want an editable GitHub provider", p)
	}
	if listed[0].Name != "Acme" {
		t.Errorf("first provider %q, want them sorted by name", listed[0].Name)
	}
	settings := signin.Settings{
		Type: signin.TypeOIDC, Name: "x", ClientID: "x",
		Issuer: "https://x.example.test",
	}
	for _, id := range []string{"local", "corp-saml", "github", "ilune-entra-1"} {
		if _, err := service.Update(context.Background(), id, settings); !errors.Is(err,
			signin.ErrReadOnly) {
			t.Errorf("update %s: error = %v, want ErrReadOnly", id, err)
		}
		if err := service.Delete(context.Background(), id); !errors.Is(err, signin.ErrReadOnly) {
			t.Errorf("delete %s: error = %v, want ErrReadOnly", id, err)
		}
	}
	if len(dex.deleted) != 0 {
		t.Errorf("Dex was asked to delete %v", dex.deleted)
	}
}

func TestDelete(t *testing.T) {
	service, dex := newService()
	ctx := context.Background()
	created, err := service.Create(ctx, signin.Settings{
		Type: signin.TypeOIDC, Name: "Okta",
		ClientID: "0oa1", Issuer: "https://acme.okta.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Delete(ctx, created.ID); err != nil || len(dex.connectors) != 1 {
		t.Fatalf("Delete = %v; connectors left %+v", err, dex.connectors)
	}
	if err := service.Delete(ctx, created.ID); !errors.Is(err, signin.ErrNotFound) {
		t.Errorf("second delete: error = %v, want ErrNotFound", err)
	}
	if _, err := service.Update(ctx, "ilune-oidc-missing", signin.Settings{}); !errors.Is(err,
		signin.ErrNotFound) {
		t.Errorf("update of a missing provider: error = %v, want ErrNotFound", err)
	}
}

func TestRedirectURI(t *testing.T) {
	service, _ := newService()
	if got := service.RedirectURI(); got != redirect {
		t.Errorf("RedirectURI = %q, want %q", got, redirect)
	}
}

// Saving a provider again removes the warning.
func TestCallbackStaleAfterTheIssuerChanges(t *testing.T) {
	ctx := context.Background()
	old, dex := newService()
	kinds := []signin.Settings{
		{
			Type: signin.TypeEntra, Name: "E", ClientID: "e", ClientSecret: secret,
			TenantID: "contoso.onmicrosoft.com",
		},
		{
			Type: signin.TypeGoogle, Name: "G", ClientID: "g", ClientSecret: secret,
			HostedDomains: []string{"acme.com"},
		},
		{
			Type: signin.TypeGitHub, Name: "H", ClientID: "h", ClientSecret: secret,
			Orgs: []string{"acme"},
		},
		{Type: signin.TypeOIDC, Name: "O", ClientID: "o", Issuer: "https://acme.okta.com"},
	}
	for _, kind := range kinds {
		if _, err := old.Create(ctx, kind); err != nil {
			t.Fatalf("create %s: %v", kind.Type, err)
		}
	}
	moved := &signin.Service{Dex: dex, Issuer: "https://ilune.other.test/dex"}
	listed, err := moved.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range listed {
		stale := provider.Type != signin.TypeLocal
		if moved.CallbackStale(provider) != stale || old.CallbackStale(provider) {
			t.Errorf("%s: stale under the new issuer %v, under the old %v; want %v, false",
				provider.ID, moved.CallbackStale(provider), old.CallbackStale(provider), stale)
		}
		if !stale {
			continue
		}
		if provider.Callback != redirect {
			t.Errorf("%s: callback %q, want the one it was saved with, %q", provider.ID,
				provider.Callback, redirect)
		}
		settings := kinds[slices.IndexFunc(kinds, func(s signin.Settings) bool {
			return s.Type == provider.Type
		})]
		settings.ClientSecret = ""
		saved, err := moved.Update(ctx, provider.ID, settings)
		if err != nil || moved.CallbackStale(saved) {
			t.Errorf("save %s again: %+v, %v; want a current callback", provider.ID, saved, err)
		}
	}
	again, err := moved.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range again {
		if moved.CallbackStale(provider) {
			t.Errorf("%s still stale after it was saved again", provider.ID)
		}
	}
}
