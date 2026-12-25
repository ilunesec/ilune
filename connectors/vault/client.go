package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// client reads the Vault HTTP API. Every call is a GET except one, which looks
// up an AppRole secret ID by its accessor. Vault only offers this as a POST,
// and it changes nothing. sdk/fetch retries throttled and transient failures
// and limits the size of responses.
type client struct {
	http *fetch.Client
	base string
}

// envelope is the wrapper around the data of most Vault responses.
type envelope struct {
	Data json.RawMessage `json:"data"`
}

func (c *client) read(ctx context.Context, path string, out any) error {
	var wrapped envelope
	if _, err := c.http.Get(ctx, c.url(path), &wrapped); err != nil {
		return err
	}
	return unwrap(path, wrapped, out)
}

// raw reads a response that has no data envelope, such as sys/health.
func (c *client) raw(ctx context.Context, path string, out any) error {
	_, err := c.http.Get(ctx, c.url(path), out)
	return err
}

// list returns the keys under a path. Vault answers 404 when there are none, so
// that is an empty list. A mount removed during the scan also answers 404. Its
// roles are gone, so the unit is still complete. A refusal is a 403, not a 404.
func (c *client) list(ctx context.Context, path string) ([]string, error) {
	var keys struct {
		Keys []string `json:"keys"`
	}
	err := c.read(ctx, path+"?list=true", &keys)
	if fetch.HasStatus(err, http.StatusNotFound) {
		return nil, nil
	}
	return keys.Keys, err
}

// lookup reads metadata with a POST, whose body says what to look up.
func (c *client) lookup(ctx context.Context, path string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("vault %s: encode request: %w", path, err)
	}
	var wrapped envelope
	header := http.Header{"Content-Type": {"application/json"}}
	if _, err := c.http.Post(ctx, c.url(path), header, payload, &wrapped); err != nil {
		return err
	}
	return unwrap(path, wrapped, out)
}

func (c *client) url(path string) string {
	return c.base + "/v1/" + path
}

func unwrap(path string, wrapped envelope, out any) error {
	if err := json.Unmarshal(wrapped.Data, out); err != nil {
		return fmt.Errorf("vault %s: decode data: %w", path, err)
	}
	return nil
}
