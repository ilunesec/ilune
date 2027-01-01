package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// target is the limit for the 95th percentile of every list query and scan request.
const target = time.Second

// query is one list call to time, by the path under /api/v1.
type query struct {
	name string
	path string
}

// queries are the list calls the web app makes most, each with the filters people use most.
// They run against the whole inventory, as the web app's do.
func queries(sourceID string, base time.Time) []query {
	soon := url.QueryEscape(base.AddDate(0, 0, 30).Format(time.RFC3339))
	return []query{
		{"identities, default (attention)", "/identities"},
		{"identities, by name", "/identities?sort=name"},
		{"identities, by last use", "/identities?sort=last_used"},
		{"identities, by owner", "/identities?sort=owner"},
		{"identities, one source with total", "/identities?include_total=true&source_id=" + sourceID},
		{"identities, search q=payments", "/identities?q=payments"},
		{"identities, search for an owner q=okafor", "/identities?q=okafor"},
		{"identities, search with no match", "/identities?q=no-such-name"},
		{"identities, kind and no owner", "/identities?kind=entra.service_principal&owner_state=none"},
		{"identities, privileged", "/identities?privileged=true"},
		{"identities, stale", "/identities?use=stale"},
		{"identities, high severity", "/identities?severity=high"},
		{"identities, expiring in 30 days", "/identities?expiring_before=" + soon},
		{"identities, 500 a page", "/identities?limit=500"},
		{"identity facets", "/identities/facets"},
		{"identity summary", "/identities/summary"},
		{"records, credentials expiring", "/records?type=credential&expiring_before=" + soon},
		{"records, search q=payments", "/records?q=payments"},
		{"records, privileged grants", "/records?type=relationship&kind=has_permission&privileged=true"},
		{"findings, open", "/findings?state=open"},
		{"findings, no owner", "/findings?check=no_owner"},
		{"finding summary", "/findings/summary"},
		{"people", "/people"},
		{"people, search q=smith", "/people?q=smith"},
		// The limit is the one the Reports page sends.
		{"report, credential expiry", "/reports/credential_expiry?limit=25"},
		{"report, stale and orphaned", "/reports/stale_and_orphaned?limit=25"},
		{"report, privileged", "/reports/privileged?limit=25"},
		{"report, changes and coverage", "/reports/changes_and_coverage?limit=25"},
	}
}

// timing is how long the calls of one query took.
type timing struct {
	name          string
	calls         int
	p50, p95, max time.Duration
	// failure is why a call failed, such as a database that did not answer in time. The query then
	// stops being called, and its timings cover the calls before.
	failure string
}

// percentile returns the nearest-rank percentile of sorted durations.
func percentile(sorted []time.Duration, pct int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := (pct*len(sorted) + 99) / 100
	return sorted[max(rank, 1)-1]
}

func summarise(name string, took []time.Duration) timing {
	if len(took) == 0 {
		return timing{name: name}
	}
	sorted := slices.Clone(took)
	slices.Sort(sorted)
	return timing{
		name: name, calls: len(took), p50: percentile(sorted, 50),
		p95: percentile(sorted, 95), max: sorted[len(sorted)-1],
	}
}

// minCalls is the fewest timed calls of a query, however long they take.
const minCalls = 5

// plan is how often to call each query: warmup times untimed, then calls times timed, one at a
// time. A query whose timed calls have taken longer than budget stops once it has had minCalls, so
// a slow query cannot hold a run for hours. Its row says how many calls it had.
type plan struct {
	calls, warmup int
	budget        time.Duration
}

func measure(ctx context.Context, c *client, qs []query, p plan) ([]timing, error) {
	results := make([]timing, 0, len(qs))
	for _, q := range qs {
		took, err := measureOne(ctx, c, q, p)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return results, ctxErr
		}
		result := summarise(q.name, took)
		if err != nil {
			result.failure = err.Error()
		}
		results = append(results, result)
	}
	return results, nil
}

// measureOne times one query. On a failed call it returns the calls timed before it.
func measureOne(ctx context.Context, c *client, q query, p plan) ([]time.Duration, error) {
	for range p.warmup {
		if _, err := c.timed(ctx, q.path); err != nil {
			return nil, err
		}
	}
	took := make([]time.Duration, 0, p.calls)
	var spent time.Duration
	for len(took) < p.calls && (len(took) < minCalls || spent < p.budget) {
		d, err := c.timed(ctx, q.path)
		if err != nil {
			return took, err
		}
		took = append(took, d)
		spent += d
	}
	return took, nil
}

// scanRequest is the part of a scan request the tool needs: its ID, to cancel it.
type scanRequest struct {
	ID string `json:"id"`
}

// measureScanRequests times requesting a scan of the source, cancelling each request before
// the next, since a source with an open request refuses another.
func measureScanRequests(
	ctx context.Context, c *client, sourceID string, calls int,
) (timing, error) {
	took := make([]time.Duration, 0, calls)
	for range calls {
		var opened []scanRequest
		start := time.Now()
		err := c.post(ctx, "/sources/"+sourceID+"/scans", map[string]any{}, &opened)
		took = append(took, time.Since(start))
		if err != nil {
			return timing{}, fmt.Errorf("request a scan: %w", err)
		}
		for _, r := range opened {
			err := c.call(ctx, http.MethodPost, "/scan-requests/"+r.ID+"/cancel", nil, nil)
			// With several scanners, cancelling one request can already close the others.
			var status statusError
			if errors.As(err, &status) && status.status == http.StatusConflict {
				continue
			}
			if err != nil {
				return timing{}, fmt.Errorf("cancel scan request %s: %w", r.ID, err)
			}
		}
	}
	return summarise("request a scan", took), nil
}

// scannable says whether an active scanner may scan the source, so that it can be asked to.
// Only a signed-in person can add a scanner, not an API token, so the tool cannot add one.
func scannable(ctx context.Context, c *client, sourceID string) (bool, error) {
	var scanners []struct {
		RetiredAt string `json:"retired_at"`
		Sources   []struct {
			ID string `json:"id"`
		} `json:"sources"`
	}
	if err := c.call(ctx, http.MethodGet, "/scanners", nil, &scanners); err != nil {
		return false, err
	}
	for _, s := range scanners {
		if s.RetiredAt != "" {
			continue
		}
		for _, listed := range s.Sources {
			if listed.ID == sourceID {
				return true, nil
			}
		}
	}
	return false, nil
}

// writeTimings prints the timings as a Markdown table.
func writeTimings(w io.Writer, title string, results []timing) {
	_, _ = fmt.Fprintf(w, "\n### %s\n\n| Call | calls | p50 | p95 | max | p95 under %s |\n"+
		"| --- | ---: | ---: | ---: | ---: | --- |\n", title, target)
	for _, r := range results {
		verdict := "yes"
		switch {
		case r.failure != "":
			verdict = "**no**: " + strings.Join(strings.Fields(strings.ReplaceAll(r.failure, "|", "/")), " ")
		case r.p95 >= target:
			verdict = "**no**"
		}
		_, _ = fmt.Fprintf(w, "| %s | %d | %s | %s | %s | %s |\n", r.name, r.calls, ms(r.p50),
			ms(r.p95), ms(r.max), verdict)
	}
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%d ms", d.Milliseconds())
}
