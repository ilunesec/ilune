package dexadmin_test

import (
	"context"
	"errors"
	"testing"

	"github.com/dexidp/dex/api/v2"

	"github.com/ilunesec/ilune/internal/dexadmin"
)

func (f *fakeDex) ListConnectors(context.Context, *api.ListConnectorReq,
) (*api.ListConnectorResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	response := &api.ListConnectorResp{}
	for _, connector := range f.connectors {
		response.Connectors = append(response.Connectors, connector)
	}
	return response, nil
}

func (f *fakeDex) CreateConnector(_ context.Context, req *api.CreateConnectorReq,
) (*api.CreateConnectorResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.connectors[req.GetConnector().GetId()]; ok {
		return &api.CreateConnectorResp{AlreadyExists: true}, nil
	}
	f.connectors[req.GetConnector().GetId()] = req.GetConnector()
	return &api.CreateConnectorResp{}, nil
}

func (f *fakeDex) UpdateConnector(_ context.Context, req *api.UpdateConnectorReq,
) (*api.UpdateConnectorResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	connector, ok := f.connectors[req.GetId()]
	if !ok {
		return &api.UpdateConnectorResp{NotFound: true}, nil
	}
	connector.Name, connector.Config = req.GetNewName(), req.GetNewConfig()
	return &api.UpdateConnectorResp{}, nil
}

func (f *fakeDex) DeleteConnector(_ context.Context, req *api.DeleteConnectorReq,
) (*api.DeleteConnectorResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.connectors[req.GetId()]; !ok {
		return &api.DeleteConnectorResp{NotFound: true}, nil
	}
	delete(f.connectors, req.GetId())
	return &api.DeleteConnectorResp{}, nil
}

func (f *fakeDex) TerminateSessionsByConnector(_ context.Context,
	req *api.TerminateSessionsByConnectorReq,
) (*api.TerminateSessionsByConnectorResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, req.GetConnectorId())
	return &api.TerminateSessionsByConnectorResp{}, nil
}

func TestConnectorLifecycle(t *testing.T) {
	dir := certificates(t)
	fake, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	ctx := context.Background()
	connector := dexadmin.Connector{
		ID: "github-1", Type: "github", Name: "GitHub", Config: []byte(`{"clientID":"a"}`),
	}

	if err := client.CreateConnector(ctx, connector); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := client.CreateConnector(ctx, connector); !errors.Is(err, dexadmin.ErrConnectorExists) {
		t.Errorf("duplicate create: error = %v, want ErrConnectorExists", err)
	}
	connector.Name, connector.Config = "GitHub (Acme)", []byte(`{"clientID":"b"}`)
	if err := client.UpdateConnector(ctx, connector); err != nil {
		t.Fatalf("update: %v", err)
	}
	listed, err := client.Connectors(ctx)
	if err != nil || len(listed) != 1 || listed[0].Name != "GitHub (Acme)" ||
		string(listed[0].Config) != `{"clientID":"b"}` || listed[0].Type != "github" {
		t.Fatalf("connectors = %+v, %v; want the updated one", listed, err)
	}
	if err := client.DeleteConnector(ctx, "github-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(fake.ended) != 1 || fake.ended[0] != "github-1" {
		t.Errorf("sessions ended for %v, want github-1", fake.ended)
	}
	for name, call := range map[string]func() error{
		"update": func() error { return client.UpdateConnector(ctx, connector) },
		"delete": func() error { return client.DeleteConnector(ctx, "github-1") },
	} {
		if err := call(); !errors.Is(err, dexadmin.ErrConnectorNotFound) {
			t.Errorf("%s of a deleted connector: error = %v, want ErrConnectorNotFound", name, err)
		}
	}
}

func TestConnectorOf(t *testing.T) {
	for subject, want := range map[string]string{
		devSubject:                            "local",
		forwardedSubject("12345", "github-1"): "github-1",
	} {
		if got, ok := dexadmin.ConnectorOf(subject); !ok || got != want {
			t.Errorf("ConnectorOf(%q) = %q, %v; want %q", subject, got, ok, want)
		}
	}
	for _, subject := range []string{
		"", "not base64!", forwardedSubject("", "github-1"),
		forwardedSubject("user", ""),
	} {
		if got, ok := dexadmin.ConnectorOf(subject); ok {
			t.Errorf("ConnectorOf(%q) = %q, true; want refused", subject, got)
		}
	}
}
