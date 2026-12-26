package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/internal/system"
	"github.com/ilunesec/ilune/record"
)

const (
	// serverVariable holds the control plane's address. ilune upload reads it when neither --server
	// nor --config is given, and it then wins over the default scanner configuration.
	serverVariable = "ILUNE_SERVER"
	// tokenVariable holds the API token when the address comes from --server or ILUNE_SERVER.
	// tokenVariable+"_FILE" can name a file with the token instead. There is no flag for the token
	// itself, because that would put it in the process list and the shell history.
	tokenVariable = "ILUNE_TOKEN" //nolint:gosec // G101: a variable name, not a credential.
	// headerLimit is the most that upload reads of a stream's first line. That line is the header,
	// which identifies the source.
	headerLimit = 1 << 20
)

const uploadExample = `  ilune upload scans/             # every .ndjson file, to server.url
  ilune upload -c ilune.yaml scans/entra-prod.ndjson
  ilune upload --server https://ilune.example.com --token-file token.txt scans/`

// uploadedRun is the part of the API's Run that ilune upload reports.
type uploadedRun struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Coverage []struct {
		Unit           string `json:"unit"`
		Status         string `json:"status"`
		Reason         string `json:"reason"`
		Cause          string `json:"cause"`
		Reconciliation string `json:"reconciliation"`
		Absent         int    `json:"absent"`
	} `json:"coverage"`
	Statistics *struct {
		Appeared   int `json:"appeared"`
		Changed    int `json:"changed"`
		Absent     int `json:"absent"`
		Reappeared int `json:"reappeared"`
		Warnings   int `json:"warnings"`
	} `json:"statistics"`
	Unseen       []string `json:"unseen"`
	UnseenHeld   []string `json:"unseen_held"`
	UnseenAbsent []string `json:"unseen_absent"`
}

// iluneSource is a source as the API lists it. ilune upload matches each stream to one.
type iluneSource struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Integration string            `json:"integration"`
	Config      map[string]string `json:"config"`
}

// uploadOptions are ilune upload's flags.
type uploadOptions struct {
	config, server, tokenFile string
	override                  bool
	// set is the command's flag set, to tell a flag given empty from one not given.
	set *pflag.FlagSet
}

// newUploadCmd builds ilune upload, which sends scan files to the control plane,
// each to the source its header describes.
func newUploadCmd() *cobra.Command {
	var opts uploadOptions
	cmd := &cobra.Command{
		Use:   "upload <file or folder>...",
		Short: "Send scan files to the control plane",
		Long: "Send scan files to the control plane over its API, from any machine or pipeline. " +
			"A folder sends every .ndjson file in it. Each file goes to the source in Ilune whose " +
			"integration and settings match its header. The address and token come from the " +
			"scanner configuration's server section, or from --server (else $" + serverVariable +
			") with --token-file (else $" + tokenVariable + cli.FileSuffix + " or $" +
			tokenVariable + "). A busy or restarting control plane is tried again up to " +
			"3 times. Exits with the worst result among the files.",
		Example: uploadExample,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cli.ExitWith(runUpload(cmd.Context(), opts, args, cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	opts.set = cmd.Flags()
	opts.set.StringVarP(&opts.config, "config", "c", "", "the scanner configuration whose "+
		"server section to use (default $"+scanconfig.Variable+", else ~/.config/ilune/ilune.yaml)")
	opts.set.StringVar(&opts.server, "server", "", "the control plane's address, such as "+
		"https://ilune.example.com, without a scanner configuration (default $"+serverVariable+")")
	opts.set.StringVar(&opts.tokenFile, "token-file", "", "a file holding the API token")
	opts.set.BoolVar(&opts.override, "override-deletion-threshold", false,
		"mark records absent and retire instances even when the deletion threshold would hold "+
			"them; with a scanner's token, only when an Operator's scan request asked for it")
	cmd.MarkFlagsMutuallyExclusive("config", "server")
	return cmd
}

// runUpload sends each scan file to its source and returns the worst exit code. A scan made on
// another machine or in a pipeline passes the same checks as any other run.
func runUpload(
	ctx context.Context, opts uploadOptions, args []string, stdout, stderr io.Writer,
) int {
	up, err := opts.uploader()
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune upload: %w", err))
	}
	paths, err := streamFiles(args)
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune upload: %w", err))
	}
	note := func(text string) { cli.WriteString(stderr, "ilune upload: "+text+"\n") }
	sources, err := up.listSources(ctx, note)
	if err != nil {
		note(cli.EscapeError(err))
		return failureCode(err)
	}
	send := batch{
		command: "ilune upload", up: up, sources: sources, override: opts.override,
		stdout: stdout, stderr: stderr,
	}
	results := make([]sourceResult, 0, len(paths))
	for i, path := range paths {
		results = append(results, sourceResult{key: path, code: send.file(ctx, path, nil)})
		if ctx.Err() != nil {
			if i+1 < len(paths) {
				note("stopped; the remaining files were not sent")
				results = append(results, sourceResult{key: paths[i+1], code: cli.ExitCancelled})
			}
			break
		}
	}
	return summarise(stderr, fmt.Sprintf("ilune upload: %d files sent", len(results)), results)
}

// batch sends files to one control plane, for ilune upload, ilune scan --upload and ilune run.
type batch struct {
	// command names the command in messages.
	command        string
	up             *uploader
	sources        []iluneSource
	override       bool
	stdout, stderr io.Writer
}

// file sends one file to the source its header describes, reports the run and returns the exit
// code. If written is not nil, it sends only the file that the scan wrote (see openScan).
func (b batch) file(ctx context.Context, path string, written os.FileInfo) int {
	note := func(text string) {
		cli.WriteString(b.stderr, fmt.Sprintf("%s: %s: %s\n", b.command, cli.EscapeControl(path),
			text))
	}
	if ctx.Err() != nil {
		note("stopped before the upload started; nothing was sent")
		return cli.ExitCancelled
	}
	file, err := openScan(path, written)
	switch {
	case errors.Is(err, errReplaced):
		note(cli.EscapeError(err))
		return cli.ExitFailed
	case err != nil:
		note(cli.EscapeError(err))
		return cli.ExitUsage
	}
	defer file.Close() //nolint:errcheck // Read-only; nothing to do about a failed close.
	source, err := sourceFor(file, b.sources)
	if err != nil {
		note(cli.EscapeError(err))
		return cli.ExitUsage
	}
	run, err := b.up.upload(ctx, source.ID, file, b.override, note)
	if err != nil {
		text, code := uploadFailure(ctx, err)
		note(text)
		return code
	}
	cli.WriteString(b.stdout, fmt.Sprintf("%s to %s\n%s", cli.EscapeControl(path),
		cli.EscapeControl(source.Name), describeUpload(run)))
	return runExitCode(run.State)
}

// errReplaced means that the file is not the one the scan wrote.
var errReplaced = errors.New("the file was replaced or removed after the scan wrote it; " +
	"nothing was sent")

// openScan opens a scan file once. The header and every upload try read from this one open file, so
// they get the same file even if another is put at path. If written is not nil, it refuses any
// other file, such as one renamed over the scan file or a link to another file.
func openScan(path string, written os.FileInfo) (*os.File, error) {
	file, err := os.Open(path) //nolint:gosec // G304: the scan file the user names.
	switch {
	case written == nil:
		return file, err
	case errors.Is(err, fs.ErrNotExist):
		return nil, errReplaced
	case err != nil:
		return nil, err
	}
	info, err := file.Stat()
	switch {
	case err != nil:
		return nil, errors.Join(err, file.Close())
	case !os.SameFile(info, written):
		return nil, errors.Join(errReplaced, file.Close())
	}
	return file, nil
}

// uploadFailure returns the message and exit code for a failed upload. If ctx is cancelled, the
// message says that the upload stopped and whether the run may be stored, and the code is
// cancelled. Otherwise the message is the error. It checks ctx only once.
func uploadFailure(ctx context.Context, err error) (string, int) {
	if ctx.Err() == nil {
		return cli.EscapeError(err), failureCode(err)
	}
	if isUnconfirmed(err) {
		return "stopped once the whole scan was sent; the run may be stored, so check the " +
			"source's run history", cli.ExitCancelled
	}
	return "stopped before the upload finished; nothing was stored", cli.ExitCancelled
}

// failureCode returns the exit code for a failed call. It is cancelled for a cancelled call, usage
// if the command's input or token must be fixed, and failed otherwise.
func failureCode(err error) int {
	if errors.Is(err, context.Canceled) {
		return cli.ExitCancelled
	}
	if refused, ok := errors.AsType[apiError](err); ok && refusedByConfiguration(refused.status) {
		return cli.ExitUsage
	}
	return cli.ExitFailed
}

// streamFiles expands the arguments into scan files, each once: a file as
// given, a folder as every .ndjson file directly in it, in name order.
func streamFiles(args []string) ([]string, error) {
	var paths []string
	var seen []os.FileInfo
	for _, arg := range args {
		info, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		found := []string{arg}
		if info.IsDir() {
			if found, err = folderStreams(arg); err != nil {
				return nil, err
			}
		}
		if paths, seen, err = addOnce(paths, seen, found); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

// addOnce appends each file of found that is not in seen. It compares files, not paths, so a file
// reached through a relative path or a link is sent once.
func addOnce(paths []string, seen []os.FileInfo, found []string) (
	[]string, []os.FileInfo, error,
) {
	for _, path := range found {
		info, err := os.Stat(path)
		if err != nil {
			return nil, nil, err
		}
		if !slices.ContainsFunc(seen, func(other os.FileInfo) bool {
			return os.SameFile(info, other)
		}) {
			seen = append(seen, info)
			paths = append(paths, path)
		}
	}
	return paths, seen, nil
}

// folderStreams lists the regular .ndjson files directly in dir, in name order. It follows the
// links in dir first. Joining a file name to dir would otherwise clean away a link/.. that the
// system resolves through the link.
func folderStreams(dir string) ([]string, error) {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".ndjson") {
			found = append(found, filepath.Join(dir, entry.Name()))
		}
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%s holds no .ndjson file", dir)
	}
	return found, nil
}

// uploader finds the control plane and checks its address and the token.
func (o uploadOptions) uploader() (*uploader, error) {
	server, err := o.target()
	if err != nil {
		return nil, err
	}
	token, err := o.token(server.TokenVariable)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fmt.Errorf("%w; or give --token-file <file holding the token>",
			missingToken(server.TokenVariable))
	}
	return newUploader(server.URL, token, server.PlainHTTP)
}

// target returns the control plane's address and the variable that holds the token. It takes the
// first of these:
//   - --server
//   - $ILUNE_SERVER, unless --config is given
//   - the server section of the scanner configuration
//
// Only the configuration can set server.plain_http.
func (o uploadOptions) target() (scanconfig.Server, error) {
	if o.set.Changed("server") {
		return scanconfig.Server{URL: o.server, TokenVariable: tokenVariable}, nil
	}
	if server := os.Getenv(serverVariable); server != "" && !o.set.Changed("config") {
		return scanconfig.Server{URL: server, TokenVariable: tokenVariable}, nil
	}
	file, err := loadConfig(o.config)
	switch {
	case err != nil && !o.set.Changed("config"):
		return scanconfig.Server{}, fmt.Errorf("%w; or give --server (or set %s) to upload "+
			"without one", err, serverVariable)
	case err != nil:
		return scanconfig.Server{}, err
	case file.Server == nil:
		return scanconfig.Server{}, fmt.Errorf("the scanner configuration has no server "+
			"section; add server.url and server.token, or give --server (or set %s)",
			serverVariable)
	}
	return *file.Server, nil
}

// token reads the API token from --token-file if the flag is given, even if it is empty. Otherwise
// it reads variable, or the file that variable_FILE names.
func (o uploadOptions) token(variable string) (string, error) {
	switch {
	case o.set.Changed("token-file") && o.tokenFile == "":
		return "", errors.New("--token-file is empty; give the path to a file holding the " +
			"API token")
	case o.set.Changed("token-file"):
		return cli.ReadSecretFile(o.tokenFile, "--token-file")
	default:
		return cli.SecretFromEnvironment(variable)
	}
}

// upload sends one scan file to the source with id. It tries again while the control plane is busy
// or the connection breaks.
func (u *uploader) upload(
	ctx context.Context, id string, file *os.File, overrideDeletionThreshold bool,
	note func(string),
) (uploadedRun, error) {
	endpoint := u.endpoint("/api/v1/sources/" + id + "/uploads")
	if overrideDeletionThreshold {
		endpoint += "?override_deletion_threshold=true"
	}
	var run uploadedRun
	err := u.withRetries(ctx, note, retryable, func() error {
		var err error
		run, err = u.uploadOnce(ctx, endpoint, file)
		return err
	})
	return run, err
}

// uploadOnce is one attempt at an upload, sending file from its start.
func (u *uploader) uploadOnce(
	ctx context.Context, endpoint string, file *os.File,
) (uploadedRun, error) {
	info, err := file.Stat()
	if err != nil {
		return uploadedRun{}, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	body := newWatchedBody(io.NewSectionReader(file, 0, info.Size()), u.limits, cancel)
	defer body.stop()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return uploadedRun{}, err
	}
	request.ContentLength = info.Size()
	request.Header.Set("Content-Type", "application/x-ndjson")
	var run uploadedRun
	err = uploadError(ctx, u.do(request, http.StatusCreated, &run), u.server.String(), u.limits)
	if err != nil && body.finished() && unsure(err) {
		return run, unconfirmedError{err: err}
	}
	return run, err
}

// unconfirmedError is an upload that failed after the whole file was sent, in a way that leaves
// open whether the run was stored. It is not sent again.
type unconfirmedError struct{ err error }

func (e unconfirmedError) Error() string {
	return e.err.Error() + "; the whole scan was sent, so the run may be stored: check the " +
		"source's run history before uploading again"
}

func (e unconfirmedError) Unwrap() error { return e.err }

// listSources lists the sources the token may upload to. A scanner token sees only the sources of
// its scanner.
func (u *uploader) listSources(ctx context.Context, note func(string)) ([]iluneSource, error) {
	var sources []iluneSource
	err := u.withRetries(ctx, note, retryable, func() error {
		ctx, cancel := context.WithTimeout(ctx, u.limits.call)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			u.endpoint("/api/v1/sources"), nil)
		if err != nil {
			return err
		}
		return callError(ctx, u.do(request, http.StatusOK, &sources), u.server.String(), u.limits)
	})
	return sources, err
}

// sourceFor finds the source of a scan file. It has the integration and settings in the file's
// header, compared as the control plane compares them (system.Same). A workspace has one source per
// system, so at most one matches.
func sourceFor(file *os.File, sources []iluneSource) (iluneSource, error) {
	header, err := readHeader(file)
	if err != nil {
		return iluneSource{}, err
	}
	meta, ok := allIntegrations()[header.Connector.ID]
	if !ok {
		return iluneSource{}, errors.New(cmp.Or(experimental.Missing(header.Connector.ID),
			fmt.Sprintf("this build of ilune has no integration %q; upload the file with the "+
				"build that wrote it, or a newer one", header.Connector.ID)))
	}
	var matches []iluneSource
	for _, source := range sources {
		if source.Integration != header.Connector.ID {
			continue
		}
		if _, _, same := system.Same(meta, source.Config, header.Source); same {
			matches = append(matches, source)
		}
	}
	if len(matches) != 1 {
		return iluneSource{}, noSingleMatch(header, matches)
	}
	return matches[0], nil
}

// noSingleMatch explains why no one source matches a header.
func noSingleMatch(header record.Header, matches []iluneSource) error {
	if len(matches) == 0 {
		return fmt.Errorf("no source in Ilune that this token may upload to has integration %q "+
			"and the file's settings (%s); add the source in Ilune, or add it to the scanner's "+
			"sources", header.Connector.ID, describeSettings(header.Source))
	}
	names := make([]string, len(matches))
	for i, source := range matches {
		names[i] = source.Name
	}
	return fmt.Errorf("several sources match the file's settings: %s", strings.Join(names, ", "))
}

// describeSettings lists settings as name=value, in name order.
func describeSettings(settings map[string]string) string {
	pairs := make([]string, 0, len(settings))
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		pairs = append(pairs, name+"="+settings[name])
	}
	if len(pairs) == 0 {
		return "none"
	}
	return strings.Join(pairs, ", ")
}

// readHeader reads a scan file's first line, its header.
func readHeader(file *os.File) (record.Header, error) {
	line, err := bufio.NewReader(io.NewSectionReader(file, 0, headerLimit)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return record.Header{}, err
	}
	var header record.Header
	if err := json.Unmarshal(line, &header); err != nil || header.Type != record.TypeHeader {
		return record.Header{}, errors.New("the file does not start with a scan header; " +
			"is it a stream ilune scan wrote?")
	}
	return header, nil
}

func describeUpload(run uploadedRun) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Run %s: %s.\n", cli.EscapeControl(run.ID), cli.EscapeControl(run.State))
	for _, unit := range run.Coverage {
		line := fmt.Sprintf("  %-32s %-9s %s", cli.EscapeControl(unit.Unit),
			cli.EscapeControl(unit.Status), cli.EscapeControl(unit.Reconciliation))
		if unit.Absent > 0 {
			line += fmt.Sprintf(" (%d absent)", unit.Absent)
		}
		switch {
		case unit.Cause != "":
			line += " [" + cli.EscapeControl(unit.Reason) + ": " + cli.EscapeControl(unit.Cause) + "]"
		case unit.Reason != "":
			line += " [" + cli.EscapeControl(unit.Reason) + "]"
		}
		b.WriteString(line + "\n")
	}
	if s := run.Statistics; s != nil {
		fmt.Fprintf(&b, "Changes: %d appeared, %d changed, %d absent, %d reappeared; %d warnings.\n",
			s.Appeared, s.Changed, s.Absent, s.Reappeared, s.Warnings)
	}
	kept := slices.DeleteFunc(slices.Clone(run.Unseen), func(unit string) bool {
		return slices.Contains(run.UnseenAbsent, unit)
	})
	writeUnits(&b, unseenNotice, kept)
	writeUnits(&b, absentNotice, run.UnseenAbsent)
	writeUnits(&b, heldNotice, run.UnseenHeld)
	return b.String()
}

const (
	// unseenNotice is the heading for the fan-out instances that the source did not list.
	unseenNotice = "Not listed by the source this time (deleted, or Ilune lost access); " +
		"their records were kept:\n"
	// absentNotice heads the unseen instances that the source lists until they
	// are deleted or moved out of view, so their records were marked absent.
	absentNotice = "No longer listed, by a source that lists these until they are deleted " +
		"or moved out of view; their records were marked absent:\n"
	// heldNotice heads the unseen instances that still count in their areas, held by the deletion
	// threshold.
	heldNotice = "Still counted in their areas, held by the deletion threshold; a new scan " +
		"uploaded with --override-deletion-threshold retires them (with a scanner's token, " +
		"an Operator must request that scan with the override):\n"
)

// writeUnits writes a heading and one line per unit, when there are any.
func writeUnits(b *strings.Builder, heading string, units []string) {
	if len(units) == 0 {
		return
	}
	b.WriteString(heading)
	for _, unit := range units {
		fmt.Fprintf(b, "  %s\n", cli.EscapeControl(unit))
	}
}

// runExitCode maps a run's state to the exit codes ilune scan uses.
func runExitCode(state string) int {
	switch state {
	case "complete", "complete_with_warnings":
		return cli.ExitOK
	case "partial":
		return cli.ExitPartial
	case "cancelled":
		return cli.ExitCancelled
	default:
		return cli.ExitFailed
	}
}
