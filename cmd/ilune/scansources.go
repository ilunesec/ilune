package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/record"
)

// scanConcurrency is how many sources one ilune scan reads at a time.
const scanConcurrency = 4

const scanExample = `  ilune scan                                 # every source, into this folder
  ilune scan --source prod-entra             # one source, into prod-entra.ndjson
  ilune scan -s prod-entra,staging-azure -o scans
  ilune scan -s prod-entra -o - > x.ndjson  # one source, to standard output
  ilune scan -o scans --upload               # and send each to server.url as it ends`

// scanOptions are ilune scan's flags.
type scanOptions struct {
	sourceFlags
	outputDir string
	areas     []string
	upload    bool
	// command is the command name for messages. Empty means ilune scan.
	command string
}

// newScanCmd builds ilune scan, which scans the selected sources of the
// scanner configuration into one record stream each.
func newScanCmd() *cobra.Command {
	var opts scanOptions
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan the selected sources and write one record stream each",
		Long: "Scan the sources --source selects, at most 4 at a time, and write each one's " +
			"record stream to <key>.ndjson in --output-dir, readable by you alone. A file is " +
			"replaced only once its whole stream has been written. One source failing does " +
			"not stop the others: the exit code is the worst result among them, and the " +
			"summary names the sources that caused it. With --upload, each stream is also " +
			"sent to the control plane in the configuration's server section as its scan " +
			"ends, as ilune upload sends it; a source scanned but not uploaded counts as failed.",
		Example: scanExample,
		Args:    cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(runScan(cmd.Context(), opts, cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}
	opts.add(cmd)
	cmd.Flags().StringVarP(&opts.outputDir, "output-dir", "o", ".", "the folder to write "+
		"<key>.ndjson in, or - for standard output when one source is selected")
	cmd.Flags().StringSliceVar(&opts.areas, "area", nil, "the areas to scan, such as "+
		"applications or secrets/<vault name>: an area, areas separated by commas, or the "+
		"flag repeated (default all); only when one source is selected")
	cmd.Flags().BoolVar(&opts.upload, "upload", false, "send each stream to the control "+
		"plane in the configuration's server section as its scan ends")
	return cmd
}

// sourceResult is how one source's scan ended.
type sourceResult struct {
	key     string
	code    int
	outcome record.Outcome
	// path is the stream's file if it was written in full, and empty otherwise.
	path string
	// written identifies the file the scan wrote at path, so that the upload can refuse a different
	// file put there later.
	written os.FileInfo
}

// runScan scans each selected source and returns the worst exit code.
func runScan(ctx context.Context, opts scanOptions, stdout, stderr io.Writer) int {
	file, sources, err := opts.load()
	if err == nil {
		err = opts.check(len(sources))
	}
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune scan: %w", err))
	}
	shared := &lockedWriter{w: stderr}
	send, code := opts.sender(ctx, file, &lockedWriter{w: stdout}, shared)
	if code != cli.ExitOK {
		return code
	}
	results := make([]sourceResult, len(sources))
	// A source still waiting when the scan is cancelled never starts, so it
	// cannot replace its earlier file with a cancelled stream.
	inTurn(ctx, len(sources), func(i int) {
		results[i] = scanSource(ctx, sources[i], opts, stdout, shared)
		if send != nil {
			results[i] = send.scanned(ctx, results[i], sources[i])
		}
	}, func(i int) {
		results[i] = notStarted(sources[i].Key, shared)
	})
	return summarise(shared, fmt.Sprintf("ilune scan: %d sources scanned", len(results)),
		results)
}

// inTurn runs do for each of n items, at most scanConcurrency at a time, and
// skipped instead for each item still waiting when ctx ends.
func inTurn(ctx context.Context, n int, do, skipped func(i int)) {
	slots := make(chan struct{}, scanConcurrency)
	var group sync.WaitGroup
	for i := range n {
		group.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				skipped(i)
				return
			}
			defer func() { <-slots }()
			if ctx.Err() != nil {
				skipped(i)
				return
			}
			do(i)
		})
	}
	group.Wait()
}

// check refuses flag combinations that cannot work, and an output folder that does not exist.
func (o scanOptions) check(selected int) error {
	if err := o.checkAreas(selected); err != nil {
		return err
	}
	switch {
	case o.outputDir == "-" && o.upload:
		return errors.New("--upload sends the files in --output-dir, so it cannot write to " +
			"standard output; give a folder")
	case o.outputDir == "-" && selected != 1:
		return errors.New("--output-dir - writes one stream to standard output, so it needs " +
			"exactly one source; choose it with --source")
	case o.outputDir == "-":
		return nil
	}
	return checkFolder(o.outputDir)
}

// checkFolder refuses an output folder that does not exist or is not a folder.
func checkFolder(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("--output-dir %s does not exist; create it first", dir)
	case err != nil:
		return fmt.Errorf("--output-dir: %w", err)
	case !info.IsDir():
		return fmt.Errorf("--output-dir %s is not a folder", dir)
	}
	return nil
}

// notStarted reports a source the scan was cancelled before it reached.
func notStarted(key string, stderr io.Writer) sourceResult {
	cli.WriteString(stderr, fmt.Sprintf("ilune scan: %s: cancelled before it started; its earlier "+
		"file was left as it was\n", key))
	return sourceResult{key: key, code: cli.ExitCancelled}
}

// scanSource scans one source into its file. A source that is refused leaves
// an earlier file as it was.
func scanSource(
	ctx context.Context, source scanconfig.Source, opts scanOptions, stdout, stderr io.Writer,
) sourceResult {
	report := &reporter{stderr: stderr, key: source.Key, command: cmp.Or(opts.command, "ilune scan")}
	scan, err := newScan(source, strings.Join(opts.areas, ","), report)
	if err == nil {
		err = discovery.Validate(scan)
	}
	if err != nil {
		return report.refused(err)
	}
	path := outputPath(opts.outputDir, source.Key)
	out, err := openOutput(path, stdout)
	if err != nil {
		return report.refused(err)
	}
	scan.Out = out
	outcome, err := discovery.Run(ctx, scan)
	if errors.Is(err, discovery.ErrInvalidRequest) {
		return report.refused(errors.Join(err, out.discard()))
	}
	if err != nil {
		report.line("%s", cli.EscapeError(err))
	}
	if err := out.finish(); err != nil {
		report.unfinished(out, path, err)
		report.summary()
		return sourceResult{key: source.Key, code: cli.ExitFailed, outcome: outcome}
	}
	report.summary()
	return sourceResult{
		key: source.Key, code: cli.OutcomeCode(outcome), outcome: outcome, path: path,
		written: out.written,
	}
}

// newScan resolves the connector, client and areas of one source's scan.
func newScan(source scanconfig.Source, areas string, report *reporter) (discovery.Scan, error) {
	ready, err := prepareSource(source)
	if err != nil {
		return discovery.Scan{}, err
	}
	scope, err := scope(ready.connector, areas)
	if err != nil {
		return discovery.Scan{}, err
	}
	return discovery.Scan{
		Connector: ready.connector, Config: ready.config, Scope: scope, HTTP: ready.client,
		Version: version, Observe: report.observe, Origin: scanOrigin(os.Getenv, os.Hostname),
	}, nil
}

// outputPath is where a source's stream goes: <key>.ndjson in dir, or - for
// standard output.
func outputPath(dir, key string) string {
	if dir == "-" {
		return "-"
	}
	return filepath.Join(dir, key+".ndjson")
}

// lockedWriter serialises writes from sources scanned at once, so each
// message stays whole.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// reporter writes one source's warnings as they happen and its coverage
// summary at the end, each line led by the source's key.
type reporter struct {
	stderr  io.Writer
	key     string
	command string
	trailer *record.Trailer
}

func (r *reporter) line(format string, args ...any) {
	cli.WriteString(r.stderr, fmt.Sprintf("%s: %s: ", cmp.Or(r.command, "ilune scan"), r.key)+
		fmt.Sprintf(format, args...)+"\n")
}

// refused reports a source that was not scanned and returns its result.
func (r *reporter) refused(err error) sourceResult {
	r.line("%s; nothing was scanned for it", cli.EscapeError(err))
	return sourceResult{key: r.key, code: cli.ExitUsage}
}

// unfinished says that the stream was not written in full, and that an
// earlier output file was kept.
func (r *reporter) unfinished(out *output, path string, err error) {
	r.line("the stream was not written in full: %s", cli.EscapeError(err))
	if out.file != nil {
		r.line("%s was left as it was", path)
	}
}

// observe reports a warning as soon as the scan emits it, and keeps the
// trailer for the summary.
func (r *reporter) observe(line record.Line) {
	switch typed := line.(type) {
	case record.Warning:
		r.line("warning: %s: %s (%d)", cli.EscapeControl(typed.Code), cli.EscapeControl(typed.Message),
			typed.Count)
	case record.Trailer:
		r.trailer = &typed
	}
}

// summary writes the source's coverage and outcome in one write, so sources
// scanned at once do not interleave.
func (r *reporter) summary() {
	if r.trailer == nil {
		r.line("the scan wrote no trailer, so its output is incomplete")
		return
	}
	var b strings.Builder
	for _, assertion := range r.trailer.Coverage {
		line := fmt.Sprintf("%s:   %-32s %s", r.key, assertion.Unit, assertion.Status)
		switch {
		case assertion.Cause != "":
			line += " (" + cli.EscapeControl(assertion.Reason) + ": " +
				cli.EscapeControl(string(assertion.Cause)) + ")"
		case assertion.Reason != "":
			line += " (" + cli.EscapeControl(assertion.Reason) + ")"
		}
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b,
		"%s: Outcome: %s. Records: %d identities, %d credentials, %d secret entries, "+
			"%d relationships, %d usage.\n",
		r.key, r.trailer.Outcome, r.trailer.Records[record.TypeIdentity],
		r.trailer.Records[record.TypeCredential], r.trailer.Records[record.TypeSecretEntry],
		r.trailer.Records[record.TypeRelationship], r.trailer.Records[record.TypeUsage])
	cli.WriteString(r.stderr, b.String())
}

// severity ranks an exit code, higher being worse. From the worst: cancelled, refused source,
// failed, partial, OK.
func severity(code int) int {
	switch code {
	case cli.ExitOK:
		return 0
	case cli.ExitPartial:
		return 1
	case cli.ExitFailed:
		return 2
	case cli.ExitUsage:
		return 3
	default:
		return 4
	}
}

// worse returns the worse of two exit codes.
func worse(a, b int) int {
	if severity(b) > severity(a) {
		return b
	}
	return a
}

// summarise returns the worst exit code and, for several sources, names the
// sources that caused it.
func summarise(stderr io.Writer, heading string, results []sourceResult) int {
	worst := cli.ExitOK
	for _, result := range results {
		worst = worse(worst, result.code)
	}
	if len(results) < 2 || worst == cli.ExitOK {
		return worst
	}
	var culprits []string
	for _, result := range results {
		if result.code == worst {
			culprits = append(culprits, cli.EscapeControl(result.key))
		}
	}
	cli.WriteString(stderr, fmt.Sprintf("%s; exit %d from %s\n", heading, worst,
		strings.Join(culprits, ", ")))
	return worst
}

// checkAreas refuses an empty --area, and --area unless exactly one source is selected, because
// area names belong to one integration.
func (o scanOptions) checkAreas(selected int) error {
	switch {
	case o.set != nil && o.set.Changed("area") && len(o.areas) == 0:
		return errors.New("--area is empty; name an area, or leave the flag out to scan them all")
	case len(o.areas) > 0 && selected != 1:
		return errors.New("--area needs exactly one source; choose it with --source")
	}
	return nil
}
