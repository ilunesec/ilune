package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
)

// newDexCertsCmd returns dex-certs, which creates the certificates for mutual TLS between the
// control plane and Dex. It keeps a set that exists, unless Ilune made it and it must be replaced.
func newDexCertsCmd() *cobra.Command {
	var dir, host string
	cmd := &cobra.Command{
		Use:   "dex-certs --dir <folder>",
		Short: "Create the certificates the control plane and Dex use for local accounts",
		Long: "Create the certificates the control plane and Dex use to authenticate each " +
			"other for local accounts, unless they exist. Put your own there instead to use " +
			"your PKI; keep their CA for this link only.",
		Args: cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An empty --dir, such as an unset variable, would write into the current folder.
			if dir == "" {
				return cli.ExitWith(usageError(cmd.ErrOrStderr(), errors.New("--dir is empty")))
			}
			return cli.ExitWith(dexCerts(dir, host, cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "folder to create the certificates in (required)")
	cmd.Flags().StringVar(&host, "dex-host", "dex",
		"host name the control plane reaches Dex's gRPC API at")
	_ = cmd.MarkFlagRequired("dir") // The flag is defined just above.
	return cmd
}

// changedNote ends a message about changed certificates. ilune-server reads them again before each
// call to Dex, so it needs no restart.
const changedNote = "; a running ilune-server reads them again at its next call to Dex\n"

// brokenNote ends the message after a failed run, which may leave the set incomplete or mixed from
// two sets. ilune-server reads these files too, so its calls to Dex can fail until dex-certs runs
// again and completes the set.
const brokenNote = "; a running ilune-server reads them again at its next call to Dex, " +
	"and its calls can fail until ilune-server dex-certs runs again and completes the set\n"

// dexCerts creates the certificates in dir for a Dex reached at host.
func dexCerts(dir, host string, stdout, stderr io.Writer) int {
	reason, err := dexadmin.GenerateCertificates(dir, host, time.Now())
	if err != nil {
		cli.WriteString(stderr, fmt.Sprintf("ilune-server dex-certs: %v\n", err))
		if reason != "" {
			cli.WriteString(stderr, "the certificates in "+dir+" may have changed, because "+reason+
				brokenNote)
		}
		return cli.ExitFailed
	}
	if reason != "" {
		cli.WriteString(stdout, "created a CA, Dex's server certificate for "+host+
			" and the control plane's client certificate in "+dir+", because "+reason+changedNote)
	} else {
		cli.WriteString(stdout, "the certificates in "+dir+" already exist and are not due for renewal\n")
	}
	return cli.ExitOK
}
