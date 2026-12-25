package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store"
)

// recoverAdminTimeout bounds opening the database and finding the person, so
// neither can hang an operator's terminal. The changes that follow have separate
// deadlines, so an interrupt cannot stop them halfway.
const recoverAdminTimeout = 30 * time.Second

// recoverAdminActor is the name of this command in the audit log. Its kind is system, because the
// operator who runs it has no identity in Ilune.
const recoverAdminActor = "cli:recover-admin"

// newRecoverAdminCmd returns recover-admin, which gives a person the Administrator role when no
// administrator can sign in. Anyone with a shell where the control plane runs can use it, so it is
// as safe as that access and no safer.
func newRecoverAdminCmd() *cobra.Command {
	var email string
	cmd := &cobra.Command{
		Use:   "recover-admin --email <address>",
		Short: "Grant the Administrator role to a person who is locked out",
		Long: "Find the person in Ilune with this email address and grant them the " +
			"Administrator role. For a local account, first give it a new password, printed on " +
			"standard output once, end its sessions and clear its one-time code, so it enrolls " +
			"again at its next sign-in. A person who signs in through another provider keeps " +
			"their password there, and matches only an address that provider verified. Each " +
			"change is recorded in the audit log. Needs the control plane's settings, " +
			"ILUNE_DEX_GRPC_* and the database included; in Compose, run it in the ilune-server " +
			"container.",
		Args: cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(recoverAdmin(cmd.Context(), email, cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&email, "email", "", "the person's email address (required)")
	_ = cmd.MarkFlagRequired("email") // The flag is defined just above.
	return cmd
}

// recoverAdmin gives the person with email the Administrator role, after it resets a local
// account's password and one-time code. It prints the new password on stdout. Everything else goes
// to stderr.
func recoverAdmin(ctx context.Context, email string, stdout, stderr io.Writer) int {
	if address, err := mail.ParseAddress(email); err != nil || address.Address != email {
		return usageError(stderr, errors.New("--email must be a plain address, such as "+
			"carol@example.com"))
	}
	config, err := accountsConfig("recover-admin")
	if err != nil {
		cli.WriteString(stderr, cli.EscapeError(err)+"\n")
		return cli.ExitFailed
	}
	ctx, cancel := context.WithTimeout(ctx, recoverAdminTimeout)
	defer cancel()
	service, err := openWorkspace(ctx, config.databaseURL, store.DefaultWorkspace)
	if err != nil {
		return recoverFailed(stderr, err)
	}
	defer service.Store.Close()
	client, err := dexadmin.Dial(config.dex)
	if err != nil {
		return recoverFailed(stderr, err)
	}
	defer func() { _ = client.Close() }()
	service.Accounts, service.AccountsIssuer = client, config.oidc.Issuer
	recovery, err := recoverPerson(ctx, service, client, email)
	if err != nil {
		return recoverFailed(stderr, err)
	}
	return reportRecovery(stdout, stderr, email, recovery)
}

// recoverPerson finds the people Dex knows by email and recovers the one that Ilune has a record
// of. It fails if there is none or more than one.
func recoverPerson(
	ctx context.Context, service *access.Service, client *dexadmin.Client, email string,
) (access.Recovery, error) {
	subjects, err := client.SubjectsByEmail(ctx, email)
	if err != nil {
		return access.Recovery{}, err
	}
	candidates := make([]access.Identity, 0, len(subjects))
	for _, subject := range subjects {
		candidates = append(candidates, access.Identity{
			Issuer: service.AccountsIssuer, Subject: subject,
		})
	}
	p := access.Principal{
		Workspace: service.Workspace, Kind: access.KindSystem, Name: recoverAdminActor,
	}
	recovery, err := service.RecoverAdministrator(ctx, p, candidates)
	switch {
	case errors.Is(err, access.ErrNotFound):
		return access.Recovery{}, fmt.Errorf("nobody in Ilune has the email address %s. Ilune "+
			"knows a person once they have signed in: sign in once with the account, or "+
			"create one with ilune-server create-account and sign in with it, then run this "+
			"again", email)
	case errors.Is(err, access.ErrSeveralToRecover):
		return access.Recovery{}, fmt.Errorf("%w: %s, such as a local account and a "+
			"provider's. Create a local account with another address with ilune-server "+
			"create-account, sign in with it once, then recover that one", err, email)
	}
	return recovery, err
}

// reportRecovery prints a local account's new password on stdout and says on
// stderr what the recovery did. It fails when the password was not written.
func reportRecovery(stdout, stderr io.Writer, email string, recovery access.Recovery) int {
	who := fmt.Sprintf("%s, subject %s", email, recovery.Identity.Subject)
	if !recovery.Local {
		connector, _ := dexadmin.ConnectorOf(recovery.Identity.Subject)
		cli.WriteString(stderr, "granted the Administrator role to "+who+", who signs in "+
			"through the sign-in provider "+cli.EscapeControl(connector)+"; their password and "+
			"one-time code stay with that provider, so nothing was reset\n")
		return cli.ExitOK
	}
	if _, err := io.WriteString(stdout, recovery.Password+"\n"); err != nil {
		return recoverFailed(stderr, fmt.Errorf("granted the Administrator role to %s and "+
			"reset its password, but writing the password failed, so nobody has it; run the "+
			"command again for a new one: %w", who, err))
	}
	cli.WriteString(stderr, "granted the Administrator role to "+who+", ended its sessions "+
		"and cleared its one-time code. Its new password, on standard output, is shown only "+
		"this once: sign in with it, enroll a new one-time code, and change the password\n")
	return cli.ExitOK
}

// recoverFailed reports err and returns the failure exit code.
func recoverFailed(stderr io.Writer, err error) int {
	cli.WriteString(stderr, "ilune-server recover-admin: "+cli.EscapeError(err)+"\n")
	return cli.ExitFailed
}
