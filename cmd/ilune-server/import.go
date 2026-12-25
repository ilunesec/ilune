package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/record"
)

// newImportCmd returns import, which stores a scan file directly in the control plane's database.
// It is for the local administrator, and uses the same ingestion service as uploads over the API.
func newImportCmd() *cobra.Command {
	var source string
	var override bool
	cmd := &cobra.Command{
		Use:   "import --source <name> [--override-deletion-threshold] <file>",
		Short: "Store a scan file in the control plane's database",
		Long: "Store a scan file in the control plane's database. Reads the database " +
			"connection string from the file ILUNE_DATABASE_URL_FILE names, or from " +
			"ILUNE_DATABASE_URL.\n\n" + importExitCodes,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if source == "" {
				return cli.ExitWith(usageError(cmd.ErrOrStderr(), errors.New("--source is empty")))
			}
			return cli.ExitWith(importScan(cmd.Context(), importRequest{
				source: source, override: override, path: args[0],
			}, cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "the source the scan belongs to (required)")
	cmd.Flags().BoolVar(&override, "override-deletion-threshold", false,
		"mark records absent and retire instances even when the deletion threshold would hold them")
	_ = cmd.MarkFlagRequired("source") // The flag is defined just above.
	return cmd
}

const importExitCodes = `Exit codes:
  0    complete, or complete with warnings
  1    failed
  2    partial: a required coverage unit is not complete
  3    invalid usage, or the file was refused: nothing was stored
  130  cancelled`

// importRequest is a scan file to store, the source it belongs to, and whether to
// override the deletion threshold.
type importRequest struct {
	source   string
	override bool
	path     string
}

func importScan(ctx context.Context, request importRequest, stdout, stderr io.Writer) int {
	url, err := requiredDatabaseURL()
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune-server import: %w", err))
	}
	file, err := os.Open(filepath.Clean(request.path))
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune-server import: %w", err))
	}
	defer file.Close() //nolint:errcheck // Read-only; nothing to do about a failed close.

	result, err := importFile(ctx, url, ingest.Upload{
		Source: request.source, Actor: "ilune-server import", Stream: file,
		OverrideDeletionThreshold: request.override,
	})
	if errors.Is(err, ingest.ErrRefused) {
		return usageError(stderr, err)
	}
	if err != nil {
		cli.WriteString(stderr, fmt.Sprintf("ilune-server import: %s\n", cli.EscapeError(err)))
		return cli.ExitFailed
	}
	cli.WriteString(stdout, describeImport(result))
	return cli.OutcomeCode(result.Outcome)
}

// importFile migrates the database at url and stores the scan file there, in the default workspace.
func importFile(ctx context.Context, url string, upload ingest.Upload) (ingest.Result, error) {
	database, err := store.Open(ctx, url)
	if err != nil {
		return ingest.Result{}, err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return ingest.Result{}, err
	}
	workspace, err := database.EnsureWorkspace(ctx, store.DefaultWorkspace)
	if err != nil {
		return ingest.Result{}, err
	}
	upload.Workspace = workspace
	service := &ingest.Service{Store: database, Metadata: connectors.Find}
	return service.Upload(ctx, upload)
}

// describeImport summarises an import for people: the run, each coverage
// unit, the changes, and the units the source did not list this time.
func describeImport(result ingest.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Run %s: %s, %d records.\n", result.Run, result.Outcome, result.Records)
	if result.Problem != "" {
		fmt.Fprintf(&b, "Problem: %s\n", cli.EscapeControl(result.Problem))
	}
	for _, unit := range result.Coverage {
		line := fmt.Sprintf("  %-32s %-9s %s", unit.Unit, unit.Status, unit.Reconciliation)
		if unit.Absent > 0 {
			line += fmt.Sprintf(" (%d absent)", unit.Absent)
		}
		b.WriteString(line + "\n")
	}
	fmt.Fprintf(&b, "Changes: %d appeared, %d changed, %d absent, %d reappeared.\n",
		result.Events[ingest.EventAppeared], result.Events[ingest.EventChanged],
		result.Events[ingest.EventAbsent], result.Events[ingest.EventReappeared])
	kept := slices.DeleteFunc(slices.Clone(result.Unseen), func(unit record.Unit) bool {
		return slices.Contains(result.UnseenAbsent, unit)
	})
	writeImportUnits(&b, "Not listed by the source this time (deleted, or Ilune lost access); "+
		"their records were kept:\n", kept)
	writeImportUnits(&b, "No longer listed, by a source that lists these until they are deleted "+
		"or moved out of view; their records were marked absent:\n", result.UnseenAbsent)
	writeImportUnits(&b, "Still counted in their areas, held by the deletion threshold; "+
		"a new scan imported with --override-deletion-threshold retires them:\n", result.UnseenHeld)
	return b.String()
}

// writeImportUnits writes a heading and one line per unit, when there are any.
func writeImportUnits(b *strings.Builder, heading string, units []record.Unit) {
	if len(units) == 0 {
		return
	}
	b.WriteString(heading)
	for _, unit := range units {
		fmt.Fprintf(b, "  %s\n", unit)
	}
}
