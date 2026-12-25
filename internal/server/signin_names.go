package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ilunesec/ilune/internal/signin"
)

const (
	// /me waits this long for provider names, because the web app cannot show a
	// page until /me answers.
	signInListTimeout = 2 * time.Second
	// Names are cached for signInNamesFresh. After a failed read, or for a
	// provider that is not in the cache, Ilune waits signInNamesRetry before
	// asking Dex again.
	signInNamesFresh = 30 * time.Second
	signInNamesRetry = 5 * time.Second
)

// errNoTurn means the caller stopped waiting while another call was reading the
// names.
var errNoTurn = errors.New("gave up waiting for the sign-in provider names")

// signInNames caches the provider names for /me. Only one read runs at a time.
// The zero value is ready to use.
type signInNames struct {
	once   sync.Once
	turn   chan struct{}
	names  map[string]string
	readAt time.Time
	err    error
	// nil means time.Now.
	now func() time.Time
}

// name returns a provider's name, reading from Dex if the cache is old. After a
// failed read there is no name until a read works. A read error is returned
// only by the call that read, so each failure is logged once. A caller that
// stops waiting gets errNoTurn.
func (n *signInNames) name(
	ctx context.Context, service *signin.Service, id string,
) (string, bool, error) {
	n.once.Do(func() { n.turn = make(chan struct{}, 1) })
	select {
	case n.turn <- struct{}{}:
	case <-ctx.Done():
		return "", false, errNoTurn
	}
	defer func() { <-n.turn }()
	name, ok := n.names[id]
	if !n.stale(ok) {
		return name, ok, nil
	}
	err := n.read(ctx, service)
	name, ok = n.names[id]
	return name, ok, err
}

// forget clears the cache after a provider changes.
func (n *signInNames) forget(ctx context.Context) {
	n.once.Do(func() { n.turn = make(chan struct{}, 1) })
	select {
	case n.turn <- struct{}{}:
	case <-ctx.Done():
		return
	}
	n.names, n.readAt, n.err = nil, time.Time{}, nil
	<-n.turn
}

func (n *signInNames) clock() time.Time {
	if n.now == nil {
		return time.Now()
	}
	return n.now()
}

func (n *signInNames) stale(found bool) bool {
	age := n.clock().Sub(n.readAt)
	switch {
	case n.readAt.IsZero():
		return true
	case n.err != nil || !found:
		return age >= signInNamesRetry
	default:
		return age >= signInNamesFresh
	}
}

// A read continues even if its caller leaves, because others use the result. A
// failed read clears the cache.
func (n *signInNames) read(ctx context.Context, service *signin.Service) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signInListTimeout)
	defer cancel()
	providers, err := service.List(ctx)
	n.readAt, n.err, n.names = n.clock(), err, nil
	if err != nil {
		return fmt.Errorf("read the sign-in providers: %w", err)
	}
	n.names = make(map[string]string, len(providers))
	for _, provider := range providers {
		n.names[provider.ID] = provider.Name
	}
	return nil
}
