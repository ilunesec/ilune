package dexadmin

import (
	"context"
	"errors"
	"fmt"

	"github.com/dexidp/dex/api/v2"
)

// Errors about sign-in providers that a caller can act on. Only the messages
// below are safe to show. ErrSessionsKept is returned with Dex's own error, which
// is not.
var (
	ErrConnectorNotFound = errors.New("no such sign-in provider")
	ErrConnectorExists   = errors.New("a sign-in provider with this ID already exists")
	// ErrSessionsKept means that the provider was removed, but its sessions
	// could not be ended. They last until they expire.
	ErrSessionsKept = errors.New("the sign-in provider was removed, but Dex did not end " +
		"the sessions opened through it")
)

// Connector is a sign-in provider as Dex stores it. Config is JSON that holds
// the client secret in plain text. Never log it, store it or return it to a
// caller.
type Connector struct {
	ID     string
	Type   string
	Name   string
	Config []byte
}

// Connectors lists all sign-in providers. Those in Dex's config file, such as
// local accounts, cannot be changed through the API.
func (c *Client) Connectors(ctx context.Context) ([]Connector, error) {
	response, err := c.dex.ListConnectors(ctx, &api.ListConnectorReq{})
	if err != nil {
		return nil, fmt.Errorf("list Dex connectors: %w", err)
	}
	connectors := make([]Connector, 0, len(response.GetConnectors()))
	for _, connector := range response.GetConnectors() {
		connectors = append(connectors, Connector{
			ID: connector.GetId(), Type: connector.GetType(), Name: connector.GetName(),
			Config: connector.GetConfig(),
		})
	}
	return connectors, nil
}

// CreateConnector adds a sign-in provider. Dex only checks that the
// configuration is JSON, so the caller must validate it.
func (c *Client) CreateConnector(ctx context.Context, connector Connector) error {
	response, err := c.dex.CreateConnector(ctx, &api.CreateConnectorReq{Connector: &api.Connector{
		Id: connector.ID, Type: connector.Type, Name: connector.Name, Config: connector.Config,
	}})
	if err != nil {
		return fmt.Errorf("create Dex connector %s: %w", connector.ID, err)
	}
	if response.GetAlreadyExists() {
		return ErrConnectorExists
	}
	return nil
}

// UpdateConnector replaces a provider's name and configuration. Dex uses the
// new configuration from the next sign-in.
func (c *Client) UpdateConnector(ctx context.Context, connector Connector) error {
	response, err := c.dex.UpdateConnector(ctx, &api.UpdateConnectorReq{
		Id: connector.ID, NewName: connector.Name, NewConfig: connector.Config,
	})
	if err != nil {
		return fmt.Errorf("update Dex connector %s: %w", connector.ID, err)
	}
	if response.GetNotFound() {
		return ErrConnectorNotFound
	}
	return nil
}

// DeleteConnector removes a sign-in provider and ends the sessions and refresh
// tokens from it, which Dex would otherwise keep. If they cannot be ended, the
// provider is still removed and the error wraps ErrSessionsKept.
func (c *Client) DeleteConnector(ctx context.Context, id string) error {
	response, err := c.dex.DeleteConnector(ctx, &api.DeleteConnectorReq{Id: id})
	if err != nil {
		return fmt.Errorf("delete Dex connector %s: %w", id, err)
	}
	if response.GetNotFound() {
		return ErrConnectorNotFound
	}
	_, err = c.dex.TerminateSessionsByConnector(ctx, &api.TerminateSessionsByConnectorReq{
		ConnectorId: id,
	})
	if err != nil {
		return fmt.Errorf("%w (is DEX_API_SESSIONS_IDENTITIES_CRUD set?): connector %s: %w",
			ErrSessionsKept, id, err)
	}
	return nil
}
