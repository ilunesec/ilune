package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// problem is the API's error answer (RFC 9457).
type problem struct {
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

// apiError is a response that refused the request.
type apiError struct {
	status int
	text   string
	// retryAfter is the answer's Retry-After, or 0.
	retryAfter time.Duration
}

func (e apiError) Error() string { return e.text }

// uploader talks to one control plane with one API token. The commands use it to upload scan files
// and to report the scanner.
type uploader struct {
	server *url.URL
	token  string
	client *http.Client
	limits limits
	// noSignIns is set once the control plane has refused sign-in results.
	noSignIns atomic.Bool
	// wait sleeps between retries. Tests replace it.
	wait func(context.Context, time.Duration) error
}

// missingToken returns the error for a missing API token. variable is the one that the command read
// the token from. It is the variable that server.token names, or ILUNE_TOKEN without a
// configuration. Naming ILUNE_TOKEN when the configuration names another variable would make the
// user set one that the command never reads.
func missingToken(variable string) error {
	from := ""
	if variable != tokenVariable {
		from = ", the variable server.token names,"
	}
	return fmt.Errorf("no API token: set %s%s to the token, or %s%s to a file holding it",
		variable, from, variable, cli.FileSuffix)
}

// newUploader checks the address. Callers check the token first, and report a missing one with
// missingToken. The token is sent only over https, with two exceptions:
//   - to this machine, where development control planes listen on http
//   - over http to any address, if plainHTTP is true. That is server.plain_http in ilune.yaml,
//     for a control plane on a private network.
func newUploader(server, token string, plainHTTP bool) (*uploader, error) {
	if server == "" {
		return nil, fmt.Errorf("no control plane: add server.url to the scanner "+
			"configuration, give --server, or set %s", serverVariable)
	}
	address, err := serverAddress(server, plainHTTP)
	if err != nil {
		return nil, err
	}
	// Do not follow redirects. Go sends the token again on a redirect to the same host or a
	// subdomain, even over http. do returns an error for a redirect.
	return &uploader{
		server: address, token: token, client: cli.NoRedirectClient(), limits: defaultLimits,
		wait: sleep,
	}, nil
}

// redirected returns the error for a redirect. The API never redirects, so a redirect comes from a
// proxy in front of it or a wrong address. where says where the redirect pointed.
func redirected(status int, where string) error {
	return apiError{status: status, text: fmt.Sprintf("the control plane answered %d %s%s; "+
		"give the address of the API itself; ilune upload follows no redirect",
		status, http.StatusText(status), where)}
}

// redirectTarget returns where a redirect pointed, for an error message. It removes credentials and
// the query string, which a Location can contain. It returns "" if there is no readable Location.
func redirectTarget(response *http.Response) string {
	location, err := response.Location()
	if err != nil {
		return ""
	}
	return fmt.Sprintf(", redirecting to %s://%s%s", location.Scheme, location.Host,
		location.EscapedPath())
}

// refusedByConfiguration reports whether status means that the command's input or token must be
// fixed, so that a retry cannot help.
func refusedByConfiguration(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden ||
		status == http.StatusNotFound || isRedirect(status)
}

func isRedirect(status int) bool {
	return status >= http.StatusMultipleChoices && status < http.StatusBadRequest
}

func (u *uploader) endpoint(path string) string {
	return u.server.String() + path
}

// do sends a request with the token and decodes the answer it expects, or
// returns the control plane's problem details as the error.
func (u *uploader) do(request *http.Request, want int, into any) error {
	request.Header.Set("Authorization", "Bearer "+u.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent())
	response, err := u.client.Do(request)
	var locationErr *fetch.LocationError
	if errors.As(err, &locationErr) {
		return redirected(locationErr.Status, " with a Location that is not a URL")
	}
	if err != nil {
		return err
	}
	defer response.Body.Close() //nolint:errcheck // The body is read in full or abandoned.
	// The body of a redirect is not read, so a slow one cannot hide the refusal.
	if isRedirect(response.StatusCode) {
		return redirected(response.StatusCode, redirectTarget(response))
	}
	if response.StatusCode != want {
		refused := refusal(response.StatusCode, u.problemBody(response))
		refused.retryAfter = retryAfter(response.Header.Get("Retry-After"), time.Now())
		return refused
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read the answer from %s: %w", request.URL.Path, err)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("decode the answer from %s: %w", request.URL.Path, err)
	}
	return nil
}

// problemBody reads the body of a refusal, to get its detail. It stops at the call limit and
// returns what arrived. The status already says what happened, so a body that is cut short or never
// ends must not delay the error or the retry.
func (u *uploader) problemBody(response *http.Response) []byte {
	stop := time.AfterFunc(u.limits.call, func() { _ = response.Body.Close() })
	defer stop.Stop()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	return body
}

// refusal describes an answer that is not the one expected.
func refusal(status int, body []byte) apiError {
	var p problem
	text := fmt.Sprintf("the control plane answered %d %s", status, http.StatusText(status))
	if json.Unmarshal(body, &p) == nil && p.Detail != "" {
		text += ": " + cli.EscapeControl(p.Detail)
	}
	if status == http.StatusUnauthorized {
		text += fmt.Sprintf("; check the API token (the variable server.token names, "+
			"--token-file, %s%s or %s), which may have expired", tokenVariable, cli.FileSuffix,
			tokenVariable)
	}
	return apiError{status: status, text: text}
}

// userAgent names this build to the control plane, which records it as the
// client of an upload.
func userAgent() string {
	return fmt.Sprintf("ilune/%s (%s; %s)", version, runtime.GOOS, runtime.GOARCH)
}

// serverAddress checks server with the same rules as server.url, and parses it.
func serverAddress(server string, plainHTTP bool) (*url.URL, error) {
	if err := scanconfig.CheckServerAddress(server, plainHTTP); err != nil {
		return nil, fmt.Errorf("the control plane's address %w", err)
	}
	return url.Parse(strings.TrimRight(server, "/"))
}
