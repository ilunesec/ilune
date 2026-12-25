package conformance

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/sdk"
)

// refusals collects the requests that the read-only guard refused. The suite
// needs this because a refused request never reaches the fake source, and the
// connector may treat the error as a failed optional read and continue.
type refusals struct {
	mu   sync.Mutex
	seen []string
}

func (r *refusals) add(refused *discovery.RefusedError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if message := refused.Error(); !slices.Contains(r.seen, message) {
		r.seen = append(r.seen, message)
	}
}

func (r *refusals) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// watch returns a copy of a guarded client that notes what its guard refuses.
func (r *refusals) watch(guarded *http.Client) *http.Client {
	watched := *guarded
	watched.Transport = &refusalWatcher{guard: guarded.Transport, refusals: r}
	return &watched
}

type refusalWatcher struct {
	guard    http.RoundTripper
	refusals *refusals
}

func (w *refusalWatcher) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := w.guard.RoundTrip(request)
	var refused *discovery.RefusedError
	if errors.As(err, &refused) {
		w.refusals.add(refused)
	}
	return response, err
}

// watchedConnector records what the guard refuses while its connector runs. It
// has to sit between the connector and the guard, because the connector may
// ignore the error.
type watchedConnector struct {
	sdk.Connector
	refusals *refusals
}

func (c watchedConnector) Discover(
	ctx context.Context, req sdk.Request, emit sdk.Emitter,
) error {
	req.HTTP = c.refusals.watch(req.HTTP)
	return c.Connector.Discover(ctx, req, emit)
}

// Check guards the client as the scanner does, because the suite calls Check
// without the discovery runtime.
func (c watchedConnector) Check(
	ctx context.Context, req sdk.Request,
) ([]sdk.Prediction, error) {
	meta := c.Metadata()
	req.HTTP = c.refusals.watch(
		discovery.ReadOnly(req.HTTP, meta.ReadOnlyPosts, meta.ReadOnlyTargets))
	return c.Connector.Check(ctx, req)
}

func reportRefused(t *testing.T, refused []string) {
	t.Helper()
	for _, message := range refused {
		t.Errorf("the read-only guard %s", message)
	}
}
