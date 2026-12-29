// Package fetch makes the read-only JSON requests that most connectors need. It
// retries throttled and temporary failures and limits the size of responses. It
// also turns the result of reading a unit into its coverage assertion.
package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ilunesec/ilune/internal/noresponse"
	"github.com/ilunesec/ilune/record"
)

const (
	// MaxResponseBytes is the largest response body that is read. It is this
	// large because a Microsoft Graph page of 999 objects with certificates can
	// be over 16 MiB.
	MaxResponseBytes = 32 << 20
	maxAttempts      = 5
	// maxBackoff is the longest wait between attempts. If a provider asks for a
	// longer wait, with Retry-After or a rate-limit reset, the request fails at
	// once instead of holding the scan for up to an hour. If the response was
	// throttling, such as a 429, the unit's reason is throttled.
	maxBackoff = time.Minute
)

// The coverage reason codes a connector sets.
const (
	ReasonPermissionMissing = "permission_missing"
	ReasonNotAvailable      = "not_available"
	ReasonThrottled         = "throttled"
	// ReasonProviderError: the source returned an error, or an answer that Ilune
	// could not read.
	ReasonProviderError = "provider_error"
	// ReasonUnreachable: the source did not answer, for example because it
	// refused the connection. Assertion adds the cause if it can tell.
	ReasonUnreachable = record.ReasonUnreachable
	// ReasonSignInFailed: the scanner could not get a credential for the source
	// from its identity provider, for example because the credential was
	// revoked, has expired or is wrong (SignInError).
	ReasonSignInFailed = "sign_in_failed"
	// ReasonLimitExceeded: one item was too big for Ilune to record in full,
	// such as every pair of two long lists. Some of it was left out.
	ReasonLimitExceeded = "limit_exceeded"
)

// An attempt returns one of these instead of a wait: noRetry to give up, or
// defaultWait to use Ilune's own backoff.
const (
	noRetry     time.Duration = -1
	defaultWait time.Duration = -2
)

// StatusError is a response that was not successful. It holds only the path and
// status, never the body, because a provider's error message can contain names
// and values from the source.
type StatusError struct {
	Status int
	Path   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d", e.Path, e.Status)
}

func (e *StatusError) retryable() bool {
	switch e.Status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// HasStatus reports whether err is a StatusError with one of the statuses.
func HasStatus(err error, statuses ...int) bool {
	var failure *StatusError
	if !errors.As(err, &failure) {
		return false
	}
	for _, status := range statuses {
		if failure.Status == status {
			return true
		}
	}
	return false
}

// Client makes requests to a source through the runtime's authorised HTTP
// client.
type Client struct {
	HTTP *http.Client
	// Sleep waits between attempts. If it is nil, a real wait is used, which
	// ends early if the context is cancelled.
	Sleep func(context.Context, time.Duration) error
	// Header is set on every request, such as an API version header. A header
	// here replaces any value already set, including the default Accept.
	Header http.Header
	// Classify is for providers that report a refusal or throttling with a
	// different status, such as AWS's 400 with an error type. If set, it
	// returns the status that an unsuccessful response stands for. It may read
	// only the fields it needs from the body, and must not keep the body.
	Classify func(status int, body []byte) int
}

// Get fetches rawURL and decodes the JSON body into out. out must have only the
// fields that the connector uses, so that a secret value in the response has
// nowhere to go. If out is nil, nothing is decoded, for a check that only needs
// the status. Get returns the response headers, because some providers use them
// for paging.
func (c *Client) Get(ctx context.Context, rawURL string, out any) (http.Header, error) {
	return c.do(ctx, call{method: http.MethodGet, rawURL: rawURL}, out)
}

// Post sends body as a POST and decodes the JSON answer into out, as Get does.
// The runtime refuses a POST that the connector has not declared read-only.
func (c *Client) Post(
	ctx context.Context, rawURL string, header http.Header, body []byte, out any,
) (http.Header, error) {
	return c.do(ctx, call{method: http.MethodPost, rawURL: rawURL, header: header, body: body}, out)
}

func (c *Client) do(ctx context.Context, request call, out any) (http.Header, error) {
	request.path = redactedPath(request.rawURL)
	var lastErr error
	for attempt := range maxAttempts {
		header, wait, err := c.try(ctx, request, out)
		if err == nil {
			return header, nil
		}
		lastErr = err
		if wait == noRetry || wait > maxBackoff || attempt == maxAttempts-1 {
			break
		}
		if err := c.sleep(ctx, backoff(attempt, wait)); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// redactedPath is the URL without its query, which can carry paging tokens.
func redactedPath(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "request"
	}
	return parsed.Host + parsed.Path
}

func (c *Client) sleep(ctx context.Context, wait time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, wait)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// call is one request, sent again on each attempt. path is rawURL without its
// query, for error messages.
type call struct {
	method, rawURL, path string
	header               http.Header
	body                 []byte
}

func (c *Client) try(ctx context.Context, a call, out any) (http.Header, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, noRetry, err
	}
	var body io.Reader
	if a.body != nil {
		body = bytes.NewReader(a.body)
	}
	request, err := http.NewRequestWithContext(ctx, a.method, a.rawURL, body)
	if err != nil {
		return nil, noRetry, fmt.Errorf("build request for %s: %w", a.path, unwrapURLError(err))
	}
	request.Header.Set("Accept", "application/json")
	for _, extra := range []http.Header{c.Header, a.header} {
		for name, values := range extra {
			request.Header[name] = values
		}
	}
	path := a.path
	response, err := c.HTTP.Do(request)
	if err != nil {
		wait, err := transportError(ctx, request.URL, path, err)
		return nil, wait, err
	}
	defer response.Body.Close() //nolint:errcheck // The body is fully read or abandoned.
	wait, err := c.decode(response, path, out)
	return response.Header, wait, err
}

// transportError returns the error and the wait for a request that failed in
// the client. A cancelled request, a broken redirect (CheckLocations) and a
// refused sign-in (RefusedSignInError) are not retried. It counts as getting no
// response only if the request itself failed. A broken redirect, or a failure
// at the address that a redirect pointed to, means that the source answered.
func transportError(
	ctx context.Context, sent *url.URL, path string, err error,
) (time.Duration, error) {
	if ctx.Err() != nil {
		return noRetry, ctx.Err()
	}
	failure := fmt.Errorf("%s: %w", path, unwrapURLError(err))
	var locationErr *LocationError
	if errors.As(err, &locationErr) {
		return noRetry, failure
	}
	wait := defaultWait
	if errors.As(err, new(*RefusedSignInError)) {
		wait = noRetry
	}
	if redirected(sent, err) {
		return wait, failure
	}
	return wait, &noresponse.Error{Err: failure}
}

// redirected reports whether err came from a request that a redirect led to.
// net/http puts the failed request's URL in its *url.Error.
func redirected(sent *url.URL, err error) bool {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return false
	}
	failed, parseErr := url.Parse(urlErr.URL)
	if parseErr != nil {
		return false
	}
	return failed.Host != sent.Host || failed.Path != sent.Path || failed.RawQuery != sent.RawQuery
}

// unwrapURLError removes the *url.Error wrapper, whose message includes the
// whole URL and its query.
func unwrapURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func (c *Client) decode(response *http.Response, path string, out any) (time.Duration, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return defaultWait, fmt.Errorf("%s: read response: %w", path, err)
	}
	if response.StatusCode != http.StatusOK {
		failure := &StatusError{Status: response.StatusCode, Path: path}
		if c.Classify != nil {
			failure.Status = c.Classify(response.StatusCode, body)
		}
		if rateLimited(response) {
			// GitHub reports an exhausted rate limit as 403. It is throttling,
			// not a missing permission.
			failure.Status = http.StatusTooManyRequests
			return untilReset(response.Header), failure
		}
		if !failure.retryable() {
			return noRetry, failure
		}
		return retryAfter(response.Header), failure
	}
	if err := decodeBody(path, body, out); err != nil {
		return noRetry, err
	}
	return 0, nil
}

// decodeBody decodes a successful response into out, or nothing if out is nil.
// It refuses a body over MaxResponseBytes.
func decodeBody(path string, body []byte, out any) error {
	if len(body) > MaxResponseBytes {
		return fmt.Errorf("%s: response exceeds %d bytes", path, MaxResponseBytes)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s: decode response: %w", path, err)
	}
	return nil
}

// rateLimited reports whether a 403 means throttling rather than a missing
// permission. GitHub's primary rate limit sets X-RateLimit-Remaining to 0. Its
// secondary rate limit sends Retry-After instead.
func rateLimited(response *http.Response) bool {
	if response.StatusCode != http.StatusForbidden {
		return false
	}
	return response.Header.Get("X-RateLimit-Remaining") == "0" ||
		response.Header.Get("Retry-After") != ""
}

// untilReset returns the wait from Retry-After. If there is none, it returns
// the time until X-RateLimit-Reset, which is in Unix seconds.
func untilReset(header http.Header) time.Duration {
	if wait := retryAfter(header); wait != defaultWait {
		return wait
	}
	reset, err := strconv.ParseInt(header.Get("X-RateLimit-Reset"), 10, 64)
	if err != nil {
		return defaultWait
	}
	return max(time.Until(time.Unix(reset, 0)), 0)
}

// retryAfter reads Retry-After, which can be seconds or an HTTP date (RFC
// 9110). A date in the past means retry now.
func retryAfter(header http.Header) time.Duration {
	value := header.Get("Retry-After")
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(time.Until(at), 0)
	}
	return defaultWait
}

// backoff returns the wait before the next attempt. A wait that the provider
// asked for is used as it is, and do stops instead of waiting longer than
// maxBackoff. Ilune's own wait doubles with each attempt, up to maxBackoff. It
// is randomised between half and all of that, so that scans that failed
// together do not retry together.
func backoff(attempt int, requested time.Duration) time.Duration {
	if requested != defaultWait {
		return requested
	}
	wait := min(time.Second<<attempt, maxBackoff)
	half := wait / 2
	return half + rand.N(half+1) //nolint:gosec // G404: jitter, not a secret.
}

// Reason returns the coverage reason code for an enumeration error.
func Reason(err error) string {
	return reading(err).Reason
}

// reading maps an enumeration error to its Cause. Reason and Assertion use it,
// so that they always agree.
func reading(err error) Cause {
	switch {
	case errors.As(err, new(*SignInError)):
		return Cause{Reason: ReasonSignInFailed}
	case HasStatus(err, http.StatusUnauthorized, http.StatusForbidden):
		return Cause{Reason: ReasonPermissionMissing, Skip: true}
	case HasStatus(err, http.StatusTooManyRequests):
		return Cause{Reason: ReasonThrottled}
	}
	if cause, ok := unreachable(err); ok {
		return Cause{Reason: ReasonUnreachable, Cause: cause}
	}
	return Cause{Reason: ReasonProviderError}
}

// Assertion turns the result of reading a unit into its coverage. A nil err
// means complete. Pass nil only if every request succeeded, or if the only
// failures were reads of extra detail that were refused or found nothing, each
// named in a warning (see sdk.Emitter.Coverage). With an error, the unit is:
//
//   - partial, if it had emitted records
//   - skipped, if it had emitted none and was refused for a missing
//     permission
//   - failed otherwise
func Assertion(unit record.Unit, err error, emitted int) record.Assertion {
	if err == nil {
		return record.Assertion{Unit: unit, Status: record.StatusComplete}
	}
	return causeAssertion(unit, reading(err), emitted)
}

// causeAssertion is the coverage of a unit that ended with an error of the
// given cause. emitted counts what was read before the error. Run and Assertion
// both use it, so that all connectors get statuses the same way.
func causeAssertion(unit record.Unit, cause Cause, emitted int) record.Assertion {
	status := record.StatusFailed
	switch {
	case emitted > 0:
		status = record.StatusPartial
	case cause.Skip:
		status = record.StatusSkipped
	}
	return record.Assertion{Unit: unit, Status: status, Reason: cause.Reason, Cause: cause.Cause}
}
