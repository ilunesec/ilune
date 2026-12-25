package main

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
)

// run executes the command line args and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, newRootCmd(stdout, stderr), args, stderr)
}

// rootHelp is the help of the ilune command. It lists the connectors that this build has.
func rootHelp() string {
	ids := strings.Join(slices.Sorted(maps.Keys(connectors)), ", ")
	return `The ilune command is the scanner: it discovers and inventories non-human
identities, and uploads them to the control plane, ilune-server.

Connectors: ` + ids + `

Exit codes:
  0    complete, or complete with warnings
  1    failed, or the stream could not be written in full
  2    partial: a required coverage unit is not complete
  3    invalid configuration or usage: nothing was scanned, or, with several
       sources, one of them was refused before it was read
  130  cancelled`
}

// newRootCmd builds the command tree, writing to stdout and stderr.
func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "ilune",
		Short:         "Scan sources for non-human identities",
		Long:          rootHelp(),
		Version:       cli.VersionText(version, commit, commitDate),
		SilenceUsage:  true,
		SilenceErrors: true,
		// A bare "ilune" is a usage error. Show the help on stderr.
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SetOut(stderr)
			if err := cmd.Help(); err != nil {
				return err
			}
			return cli.ExitError{Code: cli.ExitUsage}
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetVersionTemplate("{{.Version}}\n")
	// Declare --version here, so that Cobra does not add a -v shorthand for it.
	root.Flags().Bool("version", false, "print the version")
	root.AddCommand(
		newScanCmd(), newCheckCmd(), newUploadCmd(), newPingCmd(), newRunCmd(), newValidateCmd(),
	)
	return root
}
