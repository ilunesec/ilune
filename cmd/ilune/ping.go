package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

const pingExample = `  ilune ping                       # check every sign-in, report the scanner
  ilune ping -s prod-entra         # check one sign-in; every source is still reported`

// pingReport is what a ping sends to the control plane about the scanner. It never includes a
// setting or a credential.
type pingReport struct {
	Version string           `json:"version"`
	Host    string           `json:"host"`
	Sources []reportedSource `json:"sources"`
	// Run is true for pings from ilune run, which scans what the reply requests. Only those pings
	// count a try of each requested scan.
	Run bool `json:"run,omitempty"`
}

// reportedSource is a source in the scanner's file, as a ping names it.
type reportedSource struct {
	Name        string `json:"name"`
	Integration string `json:"integration"`
	// SignIn is set in a ping that carries the result of a test.
	SignIn *signInReport `json:"sign_in,omitempty"`
}

// pingReply is the control plane's answer to a ping.
type pingReply struct {
	Scanner      string           `json:"scanner"`
	Configured   []string         `json:"configured"`
	NotAllowed   []reportedSource `json:"not_allowed"`
	NotDetected  []string         `json:"not_detected"`
	ScanRequests []struct {
		Source                    string `json:"source"`
		OverrideDeletionThreshold bool   `json:"override_deletion_threshold"`
	} `json:"scan_requests"`
}

// newPingCmd builds ilune ping, which checks the selected sources' sign-ins and
// reports the scanner to the control plane.
func newPingCmd() *cobra.Command {
	var flags sourceFlags
	cmd := &cobra.Command{
		Use:   "ping",
		Short: "Check sign-ins and report this scanner to the control plane",
		Long: "Check the sign-in of each source --source selects, as ilune check does, then " +
			"report this scanner to the control plane in the configuration's server section: " +
			"its version, its host name, every source in the file by name and integration, " +
			"and the sign-in result of each source whose check is conclusive, never a setting " +
			"or a credential. Prints the control plane's " +
			"response and any requested scans. Requires a scanner token. Optional in a " +
			"pipeline because each upload also reports the scanner. Exits with the worst result.",
		Example: pingExample,
		Args:    cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(runPing(cmd.Context(), flags, cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	flags.add(cmd)
	return cmd
}

// runPing checks the selected sign-ins, then pings, and returns the worst
// exit code.
func runPing(ctx context.Context, flags sourceFlags, stdout, stderr io.Writer) int {
	file, sources, err := flags.load()
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune ping: %w", err))
	}
	up, err := serverUploader(file)
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune ping: %w", err))
	}
	results, worst := checkAll(ctx, sources, stderr)
	cli.WriteString(stdout, describeChecks(results))
	if worst == cli.ExitCancelled {
		return worst
	}
	note := func(text string) { cli.WriteString(stderr, "ilune ping: "+text+"\n") }
	tests := make([]signInTest, len(results))
	for i, result := range results {
		tests[i] = result.signIn
	}
	reply, err := up.ping(ctx, newPingReport(file).addSignIns(tests...), note)
	if err != nil {
		note(cli.EscapeError(err))
		return worse(worst, failureCode(err))
	}
	cli.WriteString(stdout, describePing(reply))
	return worst
}

// serverUploader returns an uploader for the control plane in the file's server section. ilune
// ping, ilune scan --upload and ilune run use it.
func serverUploader(file scanconfig.File) (*uploader, error) {
	if file.Server == nil {
		return nil, fmt.Errorf("the scanner configuration has no server section; add " +
			"server.url and server.token")
	}
	token, err := cli.SecretFromEnvironment(file.Server.TokenVariable)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, missingToken(file.Server.TokenVariable)
	}
	return newUploader(file.Server.URL, token, file.Server.PlainHTTP)
}

// newPingReport lists every source in the file, whatever --source selects.
func newPingReport(file scanconfig.File) pingReport {
	report := pingReport{Version: version, Sources: []reportedSource{}}
	if origin := scanOrigin(os.Getenv, os.Hostname); origin != nil {
		report.Host = origin.Hostname
	}
	for _, key := range slices.Sorted(maps.Keys(file.Sources)) {
		source := file.Sources[key]
		report.Sources = append(report.Sources,
			reportedSource{Name: source.Name, Integration: source.Integration})
	}
	return report
}

// ping sends the report. A control plane older than this ilune refuses sign-in results. The
// report is then sent again without them, and no later ping of this command carries any.
func (u *uploader) ping(
	ctx context.Context, report pingReport, note func(string),
) (pingReply, error) {
	if u.noSignIns.Load() {
		report = report.withoutSignIns()
	}
	reply, err := u.send(ctx, report, note)
	if !refusesSignIn(err) {
		return reply, err
	}
	u.noteNoSignIns(note)
	return u.send(ctx, report.withoutSignIns(), note)
}

// noteNoSignIns records that the control plane does not take sign-in results, and says so once.
func (u *uploader) noteNoSignIns(note func(string)) {
	if u.noSignIns.CompareAndSwap(false, true) {
		note("the server does not know sign-in results yet; upgrade ilune-server")
	}
}

func refusesSignIn(err error) bool {
	var refusal apiError
	return errors.As(err, &refusal) && refusal.status == http.StatusBadRequest &&
		strings.Contains(refusal.text, `unknown field "sign_in"`)
}

func (r pingReport) withoutSignIns() pingReport {
	sources := slices.Clone(r.Sources)
	for i := range sources {
		sources[i].SignIn = nil
	}
	r.Sources = sources
	return r
}

// send posts the report. It tries again only if the control plane cannot have counted the earlier
// try.
func (u *uploader) send(
	ctx context.Context, report pingReport, note func(string),
) (pingReply, error) {
	body, err := json.Marshal(report)
	if err != nil {
		return pingReply{}, err
	}
	var reply pingReply
	err = u.withRetries(ctx, note, retryablePing, func() error {
		ctx, cancel := context.WithTimeout(ctx, u.limits.call)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost,
			u.endpoint("/api/v1/ping"), bytes.NewReader(body))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		return callError(ctx, u.do(request, http.StatusOK, &reply), u.server.String(), u.limits)
	})
	return reply, err
}

// describePing formats the control plane's reply for people.
func describePing(reply pingReply) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Reported to Ilune as scanner %s.\n", cli.EscapeControl(reply.Scanner))
	list := func(label string, names []string) {
		if len(names) > 0 {
			fmt.Fprintf(&b, "  %s: %s\n", label, cli.EscapeControl(strings.Join(names, ", ")))
		}
	}
	list("Configured", reply.Configured)
	notAllowed := make([]string, len(reply.NotAllowed))
	for i, source := range reply.NotAllowed {
		notAllowed[i] = source.Name + " (" + source.Integration + ")"
	}
	list("Not on the scanner's list in Ilune, so not uploaded", notAllowed)
	list("On the scanner's list but not in this file", reply.NotDetected)
	requested := make([]string, len(reply.ScanRequests))
	for i, scan := range reply.ScanRequests {
		requested[i] = scan.Source
		if scan.OverrideDeletionThreshold {
			requested[i] += " (overriding the deletion threshold)"
		}
	}
	if len(requested) == 0 {
		requested = []string{"none"}
	}
	list("Scans requested", requested)
	return b.String()
}
