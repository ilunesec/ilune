package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

const checkExample = `  ilune check                        # every source
  ilune check --source prod-entra
  ilune check -s prod-entra --json`

// newCheckCmd builds ilune check, which predicts what each selected source's
// credential can read.
func newCheckCmd() *cobra.Command {
	var (
		flags  sourceFlags
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Predict which areas each selected source's credential can read",
		Long: "First try every address that a scan of the selected sources calls, and the " +
			"server if the file names one, with no credential or token. \"Connected\" means " +
			"only that the address answered: a key vault's firewall or a missing permission " +
			"can still stop the scanner, and the results show it. The addresses that the " +
			"configuration gives are shown first, and key vaults after the check, which can " +
			"take minutes if an address does not answer. Then predict, for each " +
			"source --source selects, which coverage units its credential " +
			"can read, with why and what to do where Ilune can tell. For Azure it asks every " +
			"subscription and every key vault, so it takes longer in a large tenant. Exits with " +
			"the worst result among the sources: 3 when one could not be set up, 1 when a check " +
			"failed or could not determine access to any area of a source.",
		Example: checkExample,
		Args:    cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(runCheck(cmd.Context(), flags, asJSON, cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	flags.add(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the results as JSON")
	return cmd
}

// checkResult is one source's predictions, as --json writes them.
type checkResult struct {
	Source      string       `json:"source"`
	Integration string       `json:"integration"`
	Predictions []prediction `json:"predictions"`
	Error       string       `json:"error,omitempty"`
	// Connectivity is set only by ilune check.
	Connectivity *connectivity `json:"connectivity,omitempty"`
	code         int
	signIn       signInTest
	// seen is how the check's requests ended, by host.
	seen map[string]observation
}

// prediction is one coverage unit's predicted access.
type prediction struct {
	Unit   string     `json:"unit"`
	Access sdk.Access `json:"access"`
	Detail string     `json:"detail,omitempty"`
}

// runCheck checks each selected source in turn and returns the worst exit code.
func runCheck(ctx context.Context, flags sourceFlags, asJSON bool, stdout, stderr io.Writer) int {
	file, sources, err := flags.load()
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune check: %w", err))
	}
	var shown *printed
	if !asJSON {
		shown = newPrinted(stdout)
	}
	results, worst := checkAndReach(ctx, file, sources, shown, stderr)
	if !asJSON {
		cli.WriteString(stdout, shown.section(results)+describeChecks(results))
		return worst
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		cli.WriteString(stderr, fmt.Sprintf("ilune check: write the result: %v\n", err))
		return cli.ExitFailed
	}
	return worst
}

// checkAndReach checks the sources while their addresses are tried. The checks can take minutes
// if an address does not answer, so if shown is set, the addresses that are known before them are
// printed as soon as they are tried. Errors of the checks wait until then.
func checkAndReach(
	ctx context.Context, file scanconfig.File, sources []scanconfig.Source, shown *printed,
	stderr io.Writer,
) (results []checkResult, worst int) {
	if shown != nil {
		cli.WriteString(stderr, "ilune check: now trying the addresses; one that does not answer "+
			"can take a minute\n")
	}
	addresses := startConnectivity(ctx, file.Server, sources)
	held := &heldWriter{to: stderr}
	var checks sync.WaitGroup
	checks.Go(func() { results, worst = checkAll(ctx, sources, held) })
	if shown != nil {
		known := addresses.known()
		// A cancelled run stops the requests, so they prove nothing.
		if ctx.Err() == nil {
			cli.WriteString(shown.to, shown.section(known))
			cli.WriteString(stderr, "ilune check: now checking what each source can read; this "+
				"can take several minutes if an address does not answer\n")
		}
	}
	held.release()
	checks.Wait()
	addresses.finish(results)
	if ctx.Err() != nil {
		worst = cli.ExitCancelled
	}
	return results, worst
}

// heldWriter keeps what is written to it until it is released.
type heldWriter struct {
	mu       sync.Mutex
	held     bytes.Buffer
	to       io.Writer
	released bool
}

func (w *heldWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.released {
		return w.to.Write(p)
	}
	return w.held.Write(p)
}

func (w *heldWriter) release() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.released = true
	cli.WriteString(w.to, w.held.String())
}

// checkAll checks the sources one after another until the context is
// cancelled, and returns their results and the worst exit code.
func checkAll(
	ctx context.Context, sources []scanconfig.Source, stderr io.Writer,
) ([]checkResult, int) {
	results := make([]checkResult, 0, len(sources))
	worst := cli.ExitOK
	for _, source := range sources {
		if ctx.Err() != nil {
			cli.WriteString(stderr, "ilune check: cancelled; the remaining sources were not checked\n")
			return results, cli.ExitCancelled
		}
		result := checkSource(ctx, source, fullCheck)
		if result.code == cli.ExitFailed && ctx.Err() != nil {
			result.code = cli.ExitCancelled
		}
		switch {
		case result.Error != "":
			cli.WriteString(stderr, fmt.Sprintf("ilune check: %s: %s\n", source.Key,
				cli.EscapeControl(result.Error)))
		case result.code == cli.ExitFailed:
			cli.WriteString(stderr, fmt.Sprintf(
				"ilune check: %s: could not determine access to any area\n", source.Key))
		}
		worst = worse(worst, result.code)
		results = append(results, result)
	}
	return results, worst
}

// checkFunc is a connector's Check, or a shorter one.
type checkFunc func(context.Context, sdk.Request) ([]sdk.Prediction, error)

// fullCheck is the check of every area of a source.
func fullCheck(connector sdk.Connector) checkFunc { return connector.Check }

// checkSource predicts one source's access with the check that choose picks. A source that cannot
// be set up is a usage error (3). A check that fails, or that determines no area, is a failure (1).
func checkSource(
	ctx context.Context, source scanconfig.Source, choose func(sdk.Connector) checkFunc,
) checkResult {
	result := checkResult{
		Source: source.Key, Integration: source.Integration,
		Predictions: []prediction{},
	}
	result.signIn = signInTest{name: source.Name, started: time.Now()}
	ready, err := prepareSource(source)
	if err != nil {
		result.Error, result.code = err.Error(), cli.ExitUsage
		result.signIn.result = setupFailed
		return result
	}
	client, watch := watchSignIn(ctx, ready.client)
	meta := ready.connector.Metadata()
	request := sdk.Request{
		Config: ready.config,
		HTTP:   discovery.ReadOnly(client, meta.ReadOnlyPosts, meta.ReadOnlyTargets),
	}
	predictions, err := choose(ready.connector)(ctx, request)
	result.seen = watch.hosts()
	if err != nil {
		result.Error, result.code = err.Error(), cli.ExitFailed
		result.signIn.result = watch.result(false)
		// A check that fails before its first request has a setting it cannot use.
		if ctx.Err() == nil && !watch.sent() {
			result.signIn.result = setupFailed
		}
		return result
	}
	result.signIn.result = watch.result(slices.ContainsFunc(predictions,
		func(p sdk.Prediction) bool { return p.Access == sdk.AccessSufficient }))
	for _, p := range predictions {
		result.Predictions = append(result.Predictions,
			prediction{Unit: string(p.Unit), Access: p.Access, Detail: p.Detail})
	}
	// An unreachable source is not an error from Check: every area comes back undetermined.
	if !slices.ContainsFunc(predictions, determined) {
		result.code = cli.ExitFailed
	}
	return result
}

// determined reports whether a prediction says if the credential can read the area.
func determined(p sdk.Prediction) bool {
	return p.Access == sdk.AccessSufficient || p.Access == sdk.AccessInsufficient
}

// describeChecks lists each source's predictions for people.
func describeChecks(results []checkResult) string {
	var b strings.Builder
	for _, result := range results {
		fmt.Fprintf(&b, "%s (%s)\n", result.Source, result.Integration)
		if result.Error != "" {
			b.WriteString("  not checked; see the error above\n")
		}
		for _, p := range result.Predictions {
			line := fmt.Sprintf("  %-32s %s", p.Unit, p.Access)
			if p.Detail != "" {
				line += ": " + cli.EscapeControl(p.Detail)
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}
