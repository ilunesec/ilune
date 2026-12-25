package entra

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// graph makes read-only calls to Microsoft Graph. sdk/fetch retries throttled
// and transient failures and limits the size of responses.
type graph struct {
	client *fetch.Client
	base   string
}

// list calls each for every item on every page. It returns the first error, so
// a caller never takes a partial list as complete.
func (g *graph) list(ctx context.Context, path string, each func(json.RawMessage) error) error {
	return g.pages(ctx, path, func(items []json.RawMessage) error {
		for _, item := range items {
			if err := each(item); err != nil {
				return err
			}
		}
		return nil
	})
}

// pages calls each with the items of every page. If Graph repeats a next link,
// it returns an error instead of reading the same pages again.
func (g *graph) pages(ctx context.Context, path string, each func([]json.RawMessage) error) error {
	next := g.base + path
	guard := fetch.NewPages("microsoft graph "+path, next)
	for next != "" {
		if !strings.HasPrefix(next, g.base+"/") {
			return fmt.Errorf("microsoft graph %s: next page link leaves %s", path, g.base)
		}
		var page struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"@odata.nextLink"`
		}
		if _, err := g.client.Get(ctx, next, &page); err != nil {
			return err
		}
		if err := each(page.Value); err != nil {
			return err
		}
		next = page.NextLink
		if err := guard.Next(next); err != nil {
			return err
		}
	}
	return nil
}

func (g *graph) object(ctx context.Context, path string, out any) error {
	_, err := g.client.Get(ctx, g.base+path, out)
	return err
}
