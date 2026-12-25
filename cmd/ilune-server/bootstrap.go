package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/store"
)

// bootstrapTokenTimeout bounds opening the database and issuing the token, so
// neither can hang an operator's terminal.
const bootstrapTokenTimeout = 30 * time.Second

// bootstrapTokenCommand runs bootstrap-token in the Compose install. The control plane logs it
// while no administrator exists.
const bootstrapTokenCommand = "docker compose -f deploy/compose.yaml exec ilune-server " +
	"/ilune-server bootstrap-token"

// errAdministratorExists refuses a bootstrap token once there is an administrator, because nobody
// could claim it.
var errAdministratorExists = errors.New("an administrator already exists, so the bootstrap " +
	"token is closed; ask an administrator for a role instead")

// newBootstrapTokenCmd returns the command that issues a bootstrap token. Whoever claims the token
// becomes the first administrator. The token goes only to the terminal of whoever runs the command.
// Anyone who has it and can sign in could claim the role, so it must never reach a log that others
// can read.
func newBootstrapTokenCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "bootstrap-token",
		Short: "Issue a bootstrap token for the first administrator and print it once",
		Long: "While Ilune has no administrator, issue a new bootstrap token and print it on " +
			"standard output, once; Ilune keeps only a hash. It replaces any earlier token that " +
			"was not claimed; a restart of the control plane also cancels it. Sign in to the " +
			"web UI and paste it on the \"Waiting for access\" page to become the " +
			"administrator. Refused once an administrator exists. Needs " +
			"the control plane's database setting; in Compose, run it in the ilune-server " +
			"container.",
		Args: cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(issueBootstrapToken(cmd.Context(), store.DefaultWorkspace,
				cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}
}

// issueBootstrapToken issues a bootstrap token for the named workspace and
// prints it on stdout. It fails when an administrator exists or the token
// could not be written.
func issueBootstrapToken(ctx context.Context, workspace string, stdout, stderr io.Writer) int {
	databaseURL, err := requiredDatabaseURL()
	if err != nil {
		return usageError(stderr, fmt.Errorf("ilune-server bootstrap-token: %w; in Compose, "+
			"run it in the ilune-server container, which has it", err))
	}
	ctx, cancel := context.WithTimeout(ctx, bootstrapTokenTimeout)
	defer cancel()
	service, err := openWorkspace(ctx, databaseURL, workspace)
	if err != nil {
		return bootstrapFailed(stderr, err)
	}
	defer service.Store.Close()
	token, err := service.IssueBootstrapToken(ctx)
	if err == nil && token == "" {
		err = errAdministratorExists
	}
	if err != nil {
		return bootstrapFailed(stderr, err)
	}
	if _, err := io.WriteString(stdout, token+"\n"); err != nil {
		return bootstrapFailed(stderr, fmt.Errorf("a bootstrap token was issued, but writing "+
			"it failed, so nobody has it; run the command again for a new one: %w", err))
	}
	cli.WriteString(stderr, "issued a bootstrap token, on standard output; it works once and "+
		"replaces any earlier one. Sign in to the web UI and paste it on the \"Waiting for "+
		"access\" page\n")
	return cli.ExitOK
}

// openWorkspace opens the control plane's database and the named workspace.
func openWorkspace(
	ctx context.Context, databaseURL, workspace string,
) (*access.Service, error) {
	database, err := store.Open(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	id, err := database.EnsureWorkspace(ctx, workspace)
	if err != nil {
		database.Close()
		return nil, fmt.Errorf("%w; start the control plane once first, which prepares the "+
			"database", err)
	}
	return &access.Service{Store: database, Workspace: id}, nil
}

// bootstrapFailed reports err and returns the failure exit code.
func bootstrapFailed(stderr io.Writer, err error) int {
	cli.WriteString(stderr, "ilune-server bootstrap-token: "+cli.EscapeError(err)+"\n")
	return cli.ExitFailed
}
