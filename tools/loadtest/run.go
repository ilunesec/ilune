package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// session is one command's connection to a control plane and its source.
type session struct {
	c      *client
	o      options
	source string
	// base is the time the scans' records are drawn around.
	base time.Time
	out  io.Writer
}

// runAll uploads the first scan to a new source, times the queries, uploads the changed second
// scan, and times the queries and scan requests again.
func runAll(ctx context.Context, args []string, out io.Writer) error {
	var o options
	set := flag.NewFlagSet("run", flag.ContinueOnError)
	o.addShape(set)
	o.addServer(set)
	dir := set.String("dir", os.TempDir(),
		"where to write the scan files, in a folder removed afterwards")
	if err := set.Parse(args); err != nil {
		return err
	}
	// Check the shape and the folder before the source is created, because a run cannot reuse a
	// source.
	if err := o.checkRun(); err != nil {
		return err
	}
	files, err := os.MkdirTemp(*dir, "loadtest-")
	if err != nil {
		return fmt.Errorf("make a folder for the scan files: %w", err)
	}
	defer func() { _ = os.RemoveAll(files) }()
	s, err := newSession(ctx, o, out, true)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "## Load test: %d identities, %d other records, seed %d\n",
		o.shape.identities, o.shape.records, o.shape.seed)
	for scan := 1; scan <= 2; scan++ {
		if err := s.uploadScan(ctx, scan, files); err != nil {
			return err
		}
		if err := s.timeQueries(ctx, fmt.Sprintf("After scan %d", scan)); err != nil {
			return err
		}
	}
	return s.timeScanRequests(ctx)
}

// measureOnly times the queries and scan requests against a source that an earlier run uploaded.
func measureOnly(ctx context.Context, args []string, out io.Writer) error {
	var o options
	set := flag.NewFlagSet("measure", flag.ContinueOnError)
	o.addServer(set)
	if err := set.Parse(args); err != nil {
		return err
	}
	if err := o.check(); err != nil {
		return err
	}
	s, err := newSession(ctx, o, out, false)
	if err != nil {
		return err
	}
	if err := s.timeQueries(ctx, "Queries"); err != nil {
		return err
	}
	return s.timeScanRequests(ctx)
}

// newSession connects to the control plane and finds the source. If create is true, it makes the
// source, and refuses one that already exists, so that a run always starts from an empty source.
func newSession(ctx context.Context, o options, out io.Writer, create bool) (*session, error) {
	c, err := newClient(o.server)
	if err != nil {
		return nil, err
	}
	src, err := c.findSource(ctx, o.source)
	switch {
	case err != nil:
		return nil, err
	case create && src.ID != "":
		return nil, fmt.Errorf("source %q exists already; run against a new control plane, "+
			"or use measure to time its queries again", o.source)
	case create:
		src, err = c.createSource(ctx, o.source, o.shape.tenant())
	case src.ID == "":
		err = fmt.Errorf("there is no source %q; upload with run first", o.source)
	}
	if err != nil {
		return nil, err
	}
	return &session{c: c, o: o, source: src.ID, base: today(), out: out}, nil
}

// uploadScan writes one scan to a file, uploads it and reports how long each step took and
// what the run changed.
func (s *session) uploadScan(ctx context.Context, scan int, dir string) error {
	path := filepath.Join(dir, fmt.Sprintf("loadtest-scan-%d.ndjson", scan))
	start := time.Now()
	got, err := writeFile(path, s.o.shape, scan, s.base)
	if err != nil {
		return err
	}
	generated := time.Since(start)
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("measure the scan file: %w", err)
	}
	start = time.Now()
	run, err := s.c.upload(ctx, s.source, path)
	if err != nil {
		return fmt.Errorf("upload scan %d: %w", scan, err)
	}
	took := time.Since(start)
	if err := reconciled(scan, run); err != nil {
		return err
	}
	stats := run.Statistics
	_, _ = fmt.Fprintf(s.out, "\n### Scan %d\n\n%d records, %d MB, generated in %s. "+
		"Upload and ingest: **%s** (run %s, %s): %d appeared, %d changed, %d absent, "+
		"%d reappeared.\n\n", scan, got.total, info.Size()>>20, generated.Round(time.Second),
		took.Round(time.Second), run.ID, run.State, stats.Appeared, stats.Changed,
		stats.Absent, stats.Reappeared)
	for _, unit := range run.Coverage {
		_, _ = fmt.Fprintf(s.out, "- %s: %s, %d absent\n", unit.Unit, unit.Reconciliation,
			unit.Absent)
	}
	return nil
}

func (s *session) timeQueries(ctx context.Context, title string) error {
	qs := queries(s.source, s.base)
	second, ok, cursorErr := s.secondPage(ctx)
	if ok {
		qs = append(qs, second)
	}
	results, err := measure(ctx, s.c, qs, s.o.plan)
	if cursorErr != nil {
		results = append(results, timing{
			name: secondPageName, failure: "read the first page's cursor: " + cursorErr.Error(),
		})
	}
	writeTimings(s.out, title, results)
	return err
}

const secondPageName = "identities, second page"

// secondPage returns the query for the second page of the identities list, using the cursor that
// the first page returns. The bool is false if there is no second page or the first page cannot be
// read. The error is for the report, so that the other queries are still timed.
func (s *session) secondPage(ctx context.Context) (query, bool, error) {
	var page struct {
		NextAfter string `json:"next_after"`
	}
	if err := s.c.call(ctx, http.MethodGet, "/identities", nil, &page); err != nil {
		return query{}, false, err
	}
	path := "/identities?after=" + url.QueryEscape(page.NextAfter)
	return query{name: secondPageName, path: path}, page.NextAfter != "", nil
}

func (s *session) timeScanRequests(ctx context.Context) error {
	ok, err := scannable(ctx, s.c, s.source)
	if err != nil {
		return err
	}
	if !ok {
		_, _ = fmt.Fprintf(s.out, "\nScan requests not timed: no scanner may scan source %q. "+
			"Add one, signed in, then run measure.\n", s.o.source)
		return nil
	}
	result, err := measureScanRequests(ctx, s.c, s.source, s.o.plan.calls)
	if err != nil {
		return err
	}
	writeTimings(s.out, "Scan requests", []timing{result})
	return nil
}

// reconciled refuses a run that did not complete or did not reconcile a unit. The inventory would
// not be the one the scan describes, so the timings would mislead.
func reconciled(scan int, run uploadedRun) error {
	if run.State != "complete" {
		return fmt.Errorf("scan %d: run %s ended %s, not complete", scan, run.ID, run.State)
	}
	for _, unit := range run.Coverage {
		if unit.Reconciliation != "applied" {
			return fmt.Errorf("scan %d: run %s did not reconcile %s: %s", scan, run.ID,
				unit.Unit, unit.Reconciliation)
		}
	}
	return nil
}
