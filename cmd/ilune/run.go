package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

// How long ilune run waits between pings.
const (
	defaultCycle = 30 * time.Second
	minCycle     = 10 * time.Second
	// checkInCycle does not follow --cycle: the control plane takes a scanner that has been
	// silent for 2 minutes to have stopped working on its scans.
	checkInCycle = 30 * time.Second
)

const runExample = `  ilune run                         # ping every 30 s, scan what Ilune asks for
  ilune run -c /etc/ilune/ilune.yaml --cycle 1m`

// runOptions are ilune run's flags.
type runOptions struct {
	config string
	cycle  time.Duration
}

// newRunCmd builds ilune run, the long-running scanner.
func newRunCmd() *cobra.Command {
	var opts runOptions
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run until stopped, scanning what the control plane asks for",
		Long: "Run until stopped. Each cycle, ping the control plane in the configuration's " +
			"server section, scan the sources its reply asks for, at most 4 at a time, " +
			"upload each as it ends, then wait --cycle before pinging again. While it scans, " +
			"it also pings every 30 s, so that Ilune knows it is still working. Scans only on " +
			"request. At the start it also tests the sign-in of each source, and reports each " +
			"conclusive result. A failed ping or upload is tried again next cycle and never stops the " +
			"loop. Nothing is kept on disk between cycles. Stopping it (Ctrl-C or SIGTERM) " +
			"cancels the scans in progress without uploading them, so the next start runs " +
			"them, and exits 0. Needs a scanner token.",
		Example: runExample,
		Args:    cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(runService(cmd.Context(), opts, cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVarP(&opts.config, "config", "c", "", "the scanner configuration "+
		"(default $"+scanconfig.Variable+", else ~/.config/ilune/ilune.yaml)")
	cmd.Flags().DurationVar(&opts.cycle, "cycle", defaultCycle, "how long to wait between "+
		"pings, such as 45s or 2m; at least 10s")
	return cmd
}

// runService checks the configuration, then runs cycles until ctx ends. Stopping it is the normal
// way to end it, so it then exits 0.
func runService(ctx context.Context, opts runOptions, stdout, stderr io.Writer) int {
	if opts.cycle < minCycle {
		return usageError(stderr, fmt.Errorf("ilune run: --cycle %s is under the %s minimum",
			opts.cycle, minCycle))
	}
	file, err := loadConfig(opts.config)
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune run: %w", err))
	}
	up, err := serverUploader(file)
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune run: %w", err))
	}
	report := newPingReport(file)
	report.Run = true
	s := &service{
		file: file, up: up, report: report,
		stdout: &lockedWriter{w: stdout}, stderr: &lockedWriter{w: stderr}, every: opts.cycle,
	}
	s.note(fmt.Sprintf("started; pinging %s every %s", up.server, opts.cycle))
	defer s.signInTests.Wait()
	for {
		s.cycle(ctx)
		if err := sleep(ctx, opts.cycle); err != nil {
			s.note("stopped")
			return cli.ExitOK
		}
	}
}

// service is a running ilune run.
type service struct {
	file           scanconfig.File
	up             *uploader
	report         pingReport
	stdout, stderr io.Writer
	every          time.Duration // --cycle
	// The tests of the sign-ins start once, after the first ping.
	testSignIns sync.Once
	signInTests sync.WaitGroup
}

func (s *service) note(text string) {
	cli.WriteString(s.stderr, "ilune run: "+text+"\n")
}

// cycle lists the sources the token may upload to, pings, and then scans and uploads what the reply
// asks for. The list comes first because each ping counts a try of every requested scan, so a cycle
// that cannot upload must not ping. cycle logs a failure and leaves it for the next cycle.
func (s *service) cycle(ctx context.Context) {
	sources, err := s.up.listSources(ctx, s.note)
	if err == nil {
		var reply pingReply
		reply, err = s.up.ping(ctx, s.report, s.note)
		if err == nil {
			s.testSignIns.Do(func() {
				s.signInTests.Go(func() { s.reportSignIns(ctx) })
			})
			s.scanAll(ctx, s.requested(reply, sources), sources)
			return
		}
	}
	if ctx.Err() == nil {
		s.note(cli.EscapeError(err) + "; trying again next cycle")
	}
}

// requestedScan is a scan the control plane asked for, with its source entry.
type requestedScan struct {
	source   scanconfig.Source
	override bool
}

// requested returns the scans from the reply that ilune run can do. A request must name a source in
// the file by its name in Ilune, and the reply must list that source as configured, which means the
// control plane matched its name and integration. A request is also refused if the settings in the
// file differ from those of the Ilune source. requested logs each request that it leaves out.
func (s *service) requested(reply pingReply, sources []iluneSource) []requestedScan {
	var work []requestedScan
	for _, scan := range reply.ScanRequests {
		source, ok := s.sourceNamed(scan.Source)
		if !ok || !slices.Contains(reply.Configured, scan.Source) {
			s.note(fmt.Sprintf("Ilune asks for a scan of %s, which this file does not hold "+
				"with that name and integration", cli.EscapeControl(scan.Source)))
			continue
		}
		if _, err := destination(sources, source); err != nil {
			s.note(cli.EscapeError(err) + "; not scanned")
			continue
		}
		work = append(work, requestedScan{source: source, override: scan.OverrideDeletionThreshold})
	}
	return work
}

func (s *service) sourceNamed(name string) (scanconfig.Source, bool) {
	for _, source := range s.file.Sources {
		if source.Name == name {
			return source, true
		}
	}
	return scanconfig.Source{}, false
}

// scanAll scans the requested sources, at most scanConcurrency at a time, and uploads each as it
// ends. It checks in with the control plane while it works. The scan files go into a folder that is
// removed when the cycle ends. A scan that was cut short because ilune run stopped is not
// uploaded, so its request stays open.
func (s *service) scanAll(ctx context.Context, work []requestedScan, sources []iluneSource) {
	if len(work) == 0 {
		return
	}
	dir, err := os.MkdirTemp("", "ilune-run-")
	if err != nil {
		s.note(fmt.Sprintf("make a folder for the scans: %v", err))
		return
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.note(fmt.Sprintf("remove %s: %v", dir, err))
		}
	}()
	defer s.checkIn(ctx)()
	inTurn(ctx, len(work), func(i int) {
		s.scanOne(ctx, work[i], sources, dir)
	}, func(int) {})
}

// checkIn pings every checkInCycle until the function it returns is called, which waits for a
// ping under way. These pings do not set run, so they count no try, and their replies are ignored.
func (s *service) checkIn(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	report := s.report
	report.Run = false
	done := make(chan struct{})
	go func() {
		defer close(done)
		noted := false
		for sleep(ctx, checkInCycle) == nil {
			// The retries are not noted, so that an outage does not fill the log.
			_, err := s.up.ping(ctx, report, func(string) {})
			if err != nil && ctx.Err() == nil && !noted {
				s.note("check in during the scan: " + cli.EscapeError(err))
				noted = true
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (s *service) scanOne(
	ctx context.Context, scan requestedScan, sources []iluneSource, dir string,
) {
	opts := scanOptions{outputDir: dir, command: "ilune run"}
	result := scanSource(ctx, scan.source, opts, s.stdout, s.stderr)
	send := batch{
		command: "ilune run", up: s.up, sources: sources, override: scan.override,
		stdout: s.stdout, stderr: s.stderr,
	}
	send.scanned(ctx, result, scan.source)
}
