package main

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
)

const rootLong = `ilune-server runs Ilune's control plane: the API, the web UI when
ILUNE_WEB_DIR names it, and the scheduler that requests scans. It never scans
itself: scanners run ilune, beside it with ilune run or anywhere else, pick up
the requests and upload what they read.

Reads the database connection string from the file ILUNE_DATABASE_URL_FILE
names, or from ILUNE_DATABASE_URL. Local accounts need ILUNE_DEX_GRPC_ADDR, _CA,
_CERT and _KEY.`

// newRootCmd builds the command tree, writing to stdout and stderr. The bare
// command runs the control plane.
func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	var listen string
	root := &cobra.Command{
		Use:           "ilune-server [--listen <address>]",
		Short:         "Run Ilune's control plane",
		Long:          rootLong,
		Version:       cli.VersionText(version, commit, commitDate),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(runServe(cmd.Context(), listen, cmd.ErrOrStderr()))
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetVersionTemplate("{{.Version}}\n")
	// Declare --version here, so that Cobra does not add a -v shorthand for it.
	root.Flags().Bool("version", false, "print the version")
	root.Flags().StringVar(&listen, "listen", "127.0.0.1:8080", "address to listen on")
	root.AddCommand(newImportCmd(), newHealthcheckCmd(), newDexCertsCmd(), newCreateAccountCmd(),
		newBootstrapTokenCmd(), newRecoverAdminCmd())
	return root
}
