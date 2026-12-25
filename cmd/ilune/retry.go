package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
)

// A deploy, a proxy or a dropped connection can make one call to the control plane fail. Retry it,
// so that a pipeline does not fail for that. A retried upload cannot be stored twice, because the
// control plane refuses a scan that started before the source's latest run finished.
const (
	retries      = 3
	firstBackoff = time.Second
	maxBackoff   = 30 * time.Second
)

// retryable reports whether another try may succeed after err. That is so if the control plane was
// busy or restarting, or the connection broke. It returns false for a call the caller cancelled,
// and for an upload that may have been stored because the whole stream was sent and the answer was
// lost or unclear.
func retryable(ctx context.Context, err error) bool {
	switch refused, isAnswer := errors.AsType[apiError](err); {
	case err == nil || ctx.Err() != nil || errors.Is(err, errNoAnswer):
		return false
	case isUnconfirmed(err):
		return false
	case isAnswer:
		return busy(refused.status)
	default:
		return brokenConnection(err)
	}
}

// busy reports whether status says that the control plane, or a proxy in front of it, cannot take
// the request now.
func busy(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// brokenConnection reports whether err is a connection that failed or broke off, or a stalled
// upload. The cause is the network or a restarting control plane.
func brokenConnection(err error) bool {
	// Go wraps a failed name lookup in a *net.OpError, so check for the lookup first. A name that
	// does not exist will not exist a second later.
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		return dns.IsTemporary || dns.IsTimeout
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return true
	}
	// This is a timeout without a *net.OpError, such as a slow TLS handshake. retryable has already
	// excluded an upload that was sent in full.
	if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
		return true
	}
	// A restarting control plane can close a connection without an answer, which reads as io.EOF.
	return slices.ContainsFunc(transient, func(target error) bool {
		return errors.Is(err, target)
	})
}

// transient are the errors after which the same call may succeed a moment later: a connection
// closed, cut short, reset or refused, a stalled upload, or a call past its limit.
var transient = []error{
	io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.ECONNREFUSED, errStalled,
	context.DeadlineExceeded,
}

// retryablePing reports whether a ping may be sent again. It may only if the control plane cannot
// have counted it, because each ping it accepts counts a try of every open scan request. That is so
// if it answered 429 or 503, or the connection never opened.
func retryablePing(ctx context.Context, err error) bool {
	return retryable(ctx, err) && (notTaken(err) || neverConnected(err))
}

// neverConnected reports whether the call failed before it reached the control plane, in the name
// lookup, the connection or the connection to a proxy.
func neverConnected(err error) bool {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	op, ok := errors.AsType[*net.OpError](err)
	return ok && (op.Op == "dial" || op.Op == "proxyconnect")
}

// notTaken reports whether err is a 429 or 503 answer. The control plane was busy and refused the
// request before it acted on it.
func notTaken(err error) bool {
	refused, ok := errors.AsType[apiError](err)
	return ok && (refused.status == http.StatusTooManyRequests ||
		refused.status == http.StatusServiceUnavailable)
}

// unsure reports whether err leaves open that the control plane acted. That is so if there was no
// answer or a broken one, or a 5xx server error, which can come after the upload was stored. A 4xx
// answer or a 503 means it was not stored.
func unsure(err error) bool {
	refused, ok := errors.AsType[apiError](err)
	return !ok || (refused.status >= http.StatusInternalServerError && !notTaken(err))
}

// isUnconfirmed reports an upload that may have been stored.
func isUnconfirmed(err error) bool {
	_, ok := errors.AsType[unconfirmedError](err)
	return ok
}

// backoff returns how long to wait before retry n, where 1 is the first. It uses the Retry-After of
// the answer if there is one. Otherwise it waits 1 second, doubled for each later retry. Both are
// at most 30 seconds.
func backoff(n int, err error) time.Duration {
	if refused, ok := errors.AsType[apiError](err); ok && refused.retryAfter > 0 {
		return min(refused.retryAfter, maxBackoff)
	}
	return min(firstBackoff<<(n-1), maxBackoff)
}

// retryAfter reads a Retry-After header in seconds or as an HTTP date, or
// returns 0 when it is absent or unreadable.
func retryAfter(header string, now time.Time) time.Duration {
	if header == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(header); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

// sleep waits d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// withRetries runs attempt. While again reports that the error may clear, it runs attempt up to
// retries more times. It calls note before each wait.
func (u *uploader) withRetries(
	ctx context.Context, note func(string), again func(context.Context, error) bool,
	attempt func() error,
) error {
	err := attempt()
	for n := 1; n <= retries && again(ctx, err); n++ {
		wait := backoff(n, err)
		note(fmt.Sprintf("%s; trying again in %s (retry %d of %d)", cli.EscapeError(err), wait,
			n, retries))
		if err := u.wait(ctx, wait); err != nil {
			return err
		}
		err = attempt()
	}
	return err
}
