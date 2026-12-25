package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ilunesec/ilune/internal/cli"
)

// client calls the control plane's API with an API token.
type client struct {
	base  string
	token string
	http  *http.Client
}

// newClient reads the token from ILUNE_TOKEN_FILE or ILUNE_TOKEN, as ilune upload does. A flag
// would put it in the process list.
func newClient(server string) (*client, error) {
	token, err := cli.SecretFromEnvironment("ILUNE_TOKEN")
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, errors.New("set ILUNE_TOKEN_FILE or ILUNE_TOKEN to an API token of " +
			"an Operator or Administrator")
	}
	if err := checkServer(server); err != nil {
		return nil, err
	}
	return &client{
		base: strings.TrimSuffix(server, "/") + "/api/v1", token: token,
		http: &http.Client{Timeout: callTimeout},
	}, nil
}

// callTimeout limits every call. An upload takes the longest, and the control plane gives it at
// most 30 minutes.
const callTimeout = 35 * time.Minute

// checkServer refuses an address that the token must not be sent to. As with ilune upload, the
// token goes over plain HTTP only to this machine. The check is simpler than the one ilune upload
// makes.
func checkServer(server string) error {
	address, err := url.Parse(server)
	if err != nil || address.Hostname() == "" {
		return fmt.Errorf("-server %q is not a URL such as http://127.0.0.1:18080", server)
	}
	local := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	if address.Scheme == "https" || (address.Scheme == "http" && local[address.Hostname()]) {
		return nil
	}
	return fmt.Errorf("-server %q must be https, or http to this machine", server)
}

// call sends one request and decodes a 2xx answer into out, unless out is nil. Any other
// status is an error that quotes the problem the API returned.
func (c *client) call(
	ctx context.Context, method, path string, body io.Reader, out any,
) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", contentType(body))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s %s: read the answer: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		return statusError{
			status: resp.StatusCode,
			text:   fmt.Sprintf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(data)),
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decode the answer: %w", method, path, err)
	}
	return nil
}

// statusError is an answer outside 2xx, quoting the problem the API returned.
type statusError struct {
	status int
	text   string
}

func (e statusError) Error() string { return e.text }

// contentType returns the content type of a scan file if body is a file, and of JSON otherwise.
func contentType(body io.Reader) string {
	if _, isFile := body.(*os.File); isFile {
		return "application/x-ndjson"
	}
	return "application/json"
}

func (c *client) post(ctx context.Context, path string, in, out any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode the request to %s: %w", path, err)
	}
	return c.call(ctx, http.MethodPost, path, bytes.NewReader(data), out)
}

// queryTimeout bounds one timed call. It is above the 2 minutes the control plane gives a
// response, so a slow query is timed rather than cut off here.
const queryTimeout = 3 * time.Minute

// timed sends a GET, reads the whole answer and returns how long that took.
func (c *client) timed(ctx context.Context, path string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	start := time.Now()
	err := c.call(ctx, http.MethodGet, path, nil, nil)
	return time.Since(start), err
}

// source is the part of the API's Source the tool uses.
type source struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// findSource returns the source named name, or one with an empty ID if there is none.
func (c *client) findSource(ctx context.Context, name string) (source, error) {
	var sources []source
	if err := c.call(ctx, http.MethodGet, "/sources", nil, &sources); err != nil {
		return source{}, err
	}
	for _, s := range sources {
		if s.Name == name {
			return s, nil
		}
	}
	return source{}, nil
}

// createSource creates the source with its schedule off. Otherwise the scheduler would open a scan
// request, and the timed scan requests would conflict with it.
func (c *client) createSource(ctx context.Context, name, tenant string) (source, error) {
	var created source
	err := c.post(ctx, "/sources", map[string]any{
		"name": name, "integration": "entra", "config": map[string]string{"tenant_id": tenant},
	}, &created)
	if err != nil {
		return created, err
	}
	data, err := json.Marshal(map[string]any{"enabled": false, "interval_hours": 24})
	if err != nil {
		return created, fmt.Errorf("encode the schedule: %w", err)
	}
	err = c.call(ctx, http.MethodPut, "/sources/"+created.ID+"/schedule",
		bytes.NewReader(data), nil)
	return created, err
}

// uploadedRun is the part of the API's Run that the tool reports.
type uploadedRun struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	Statistics struct {
		Appeared   int `json:"appeared"`
		Changed    int `json:"changed"`
		Absent     int `json:"absent"`
		Reappeared int `json:"reappeared"`
	} `json:"statistics"`
	Coverage []struct {
		Unit           string `json:"unit"`
		Reconciliation string `json:"reconciliation"`
		Absent         int    `json:"absent"`
	} `json:"coverage"`
}

// upload sends a scan file to the source and returns the run it made.
func (c *client) upload(ctx context.Context, sourceID, path string) (uploadedRun, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return uploadedRun{}, fmt.Errorf("open the scan file: %w", err)
	}
	defer func() { _ = file.Close() }()
	var run uploadedRun
	err = c.call(ctx, http.MethodPost, "/sources/"+sourceID+"/uploads", file, &run)
	return run, err
}
