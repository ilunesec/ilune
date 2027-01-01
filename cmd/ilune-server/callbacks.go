package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/ilunesec/ilune/internal/signin"
)

// callbackRetry is how the control plane asks Dex for the sign-in providers when it starts: how
// many times, how long it waits between tries, and how long one try may take. Compose does not
// start Dex before the control plane, so the first tries can fail or hang while Dex starts.
type callbackRetry struct {
	attempts int
	every    time.Duration
	timeout  time.Duration
}

var callbackCheck = callbackRetry{attempts: 24, every: 5 * time.Second, timeout: 10 * time.Second}

// startCallbackCheck runs warnStaleCallbacks in the background and returns a
// function that cancels it and waits for it to stop.
func startCallbackCheck(
	ctx context.Context, logger *slog.Logger, signIn *signin.Service, retry callbackRetry,
) func() {
	checkCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		warnStaleCallbacks(checkCtx, logger, signIn, retry)
	}()
	return func() {
		cancel()
		<-done
	}
}

// warnStaleCallbacks logs a warning for each sign-in provider with a redirect URI that was built
// from another issuer. That happens when the address of the stack changes. Sign-in through the
// provider fails until you register the new redirect URI there and save the provider again on the
// Sign-in tab. The log gives the provider and both redirect URIs, never its secret, which
// signin.Provider does not hold. If Dex never answers, the log says that the check was not made.
func warnStaleCallbacks(
	ctx context.Context, logger *slog.Logger, signIn *signin.Service, retry callbackRetry,
) {
	var err error
	for attempt := range retry.attempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(retry.every):
			}
		}
		var providers []signin.Provider
		if providers, err = listWithin(ctx, signIn, retry.timeout); err == nil {
			logStaleCallbacks(logger, signIn, providers)
			return
		}
	}
	if ctx.Err() == nil {
		logger.Warn("could not check whether the sign-in providers' redirect URIs match the "+
			"issuer; the Sign-in tab marks any that do not", "error", err)
	}
}

func listWithin(
	ctx context.Context, signIn *signin.Service, timeout time.Duration,
) ([]signin.Provider, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return signIn.List(ctx)
}

func logStaleCallbacks(logger *slog.Logger, signIn *signin.Service, providers []signin.Provider) {
	for _, provider := range providers {
		if !signIn.CallbackStale(provider) {
			continue
		}
		logger.Warn("a sign-in provider holds the redirect URI of another address, so sign-in "+
			"through it fails; register redirect_uri with the provider, then select Edit and "+
			"Save changes on its row on the Sign-in tab",
			"provider", provider.ID, "name", provider.Name, "redirect_uri", signIn.RedirectURI(),
			"saved_redirect_uri", provider.Callback)
	}
}
