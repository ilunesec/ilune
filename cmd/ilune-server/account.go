package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/store"
)

// createAccountTimeout bounds opening the database and the one call to Dex, so
// neither can hang an operator's terminal.
const createAccountTimeout = 30 * time.Second

// createAccountActor is the name of this command in the audit log. Its kind is system, because the
// operator who runs it has no identity in Ilune.
const createAccountActor = "cli:create-account"

// newCreateAccountCmd creates a local account in Dex. It is how an install
// gets its first account, since the bundled Dex starts with none.
func newCreateAccountCmd() *cobra.Command {
	var email, username string
	cmd := &cobra.Command{
		Use:   "create-account --email <address> --username <name>",
		Short: "Create a local account in Dex and print its password once",
		Long: "Create a local account in Dex, the bundled sign-in provider, record it in " +
			"Ilune's audit log, and print its generated password on standard output, once; Dex " +
			"keeps only a hash. The account has no role in Ilune: sign in with it, then claim " +
			"the bootstrap token or ask an administrator for a role. Needs the control " +
			"plane's settings, ILUNE_DEX_GRPC_* and the database included; in Compose, run it " +
			"in the ilune-server container.",
		Args: cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(createAccount(cmd.Context(), email, username,
				cmd.OutOrStdout(), cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&email, "email", "", "the address the account signs in with (required)")
	cmd.Flags().StringVar(&username, "username", "", "the account's display name (required)")
	_ = cmd.MarkFlagRequired("email")    // The flag is defined just above.
	_ = cmd.MarkFlagRequired("username") // The flag is defined just above.
	return cmd
}

// createAccount creates the account in Dex, records it in the audit log and prints its password on
// stdout. It prints the password even if recording fails, because the account exists anyway.
func createAccount(ctx context.Context, email, username string, stdout, stderr io.Writer) int {
	if err := checkAccount(email, username); err != nil {
		return usageError(stderr, err)
	}
	config, err := accountsConfig("create-account")
	if err != nil {
		cli.WriteString(stderr, cli.EscapeError(err)+"\n")
		return cli.ExitFailed
	}
	ctx, cancel := context.WithTimeout(ctx, createAccountTimeout)
	defer cancel()
	audit, err := openAccountsAudit(ctx, config.databaseURL)
	if err != nil {
		return failed(stderr, err)
	}
	defer audit.Store.Close()
	userID, password, err := createInDex(ctx, config.dex, email, username)
	if err != nil {
		return failed(stderr, err)
	}
	subject := dexadmin.Subject(userID)
	recorded := recordAccount(ctx, audit, config.oidc.Issuer, email, subject)
	_, written := io.WriteString(stdout, password+"\n")
	return reportAccount(stderr, email, subject, written, recorded)
}

// openAccountsAudit opens the control plane's database and its default workspace, where the audit
// log is.
func openAccountsAudit(ctx context.Context, databaseURL string) (*access.Service, error) {
	return openWorkspace(ctx, databaseURL, store.DefaultWorkspace)
}

// createInDex creates the account and returns its Dex user ID and password.
func createInDex(
	ctx context.Context, config dexadmin.Config, email, username string,
) (string, string, error) {
	client, err := dexadmin.Dial(config)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = client.Close() }()
	userID, password, err := client.Create(ctx, email, username)
	if errors.Is(err, dexadmin.ErrExists) {
		// A retry also gets this error if the answer to the first call was lost. That password
		// cannot be recovered.
		return "", "", fmt.Errorf("%w; choose another --email", err)
	}
	return userID, password, err
}

// recordAccount writes the same audit event as the Users page, with this command as the actor.
// Audit gives the write its own deadline, so an interrupt after Dex created the account does not
// skip it.
func recordAccount(
	ctx context.Context, audit *access.Service, issuer, email, subject string,
) error {
	p := access.Principal{
		Workspace: audit.Workspace, Kind: access.KindSystem, Name: createAccountActor,
	}
	return audit.Audit(ctx, p, access.Event{
		Action: access.ActionLocalAccountCreated, Target: issuer + "#" + subject,
		Outcome: access.OutcomeSucceeded,
		Detail:  map[string]any{"email": email, "subject": subject},
	})
}

// reportAccount says on stderr what happened to a created account. It fails
// when its password was not written or the account was not recorded.
func reportAccount(stderr io.Writer, email, subject string, written, recorded error) int {
	var problems []error
	if written != nil {
		problems = append(problems, fmt.Errorf("the account %s was created, but writing its "+
			"password failed, so nobody has it; create another with a different --email: %w",
			email, written))
	}
	if recorded != nil {
		problems = append(problems, fmt.Errorf("the account %s, subject %s, was created, but "+
			"recording it in the audit log failed, so it exists unaudited: %w",
			email, subject, recorded))
	}
	if len(problems) > 0 {
		return failed(stderr, errors.Join(problems...))
	}
	cli.WriteString(stderr, "created the local account "+email+", subject "+subject+
		"; its password, on standard output, is shown only this once\n")
	return cli.ExitOK
}

// accountsConfig reads the control plane's settings, which must include all
// four ILUNE_DEX_GRPC_* ones.
func accountsConfig(command string) (serveConfig, error) {
	config, err := loadServeConfig()
	if err == nil && config.dex == (dexadmin.Config{}) {
		err = errors.New("ilune-server: set ILUNE_DEX_GRPC_ADDR, ILUNE_DEX_GRPC_CA, " +
			"ILUNE_DEX_GRPC_CERT and ILUNE_DEX_GRPC_KEY")
	}
	if err != nil {
		return serveConfig{}, fmt.Errorf("%w; %s needs the control plane's "+
			"settings: in Compose, run it in the ilune-server container, which has them", err,
			command)
	}
	return config, nil
}

// checkAccount applies the limits the API puts on a new local account.
func checkAccount(email, username string) error {
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || len(email) > 254 {
		return errors.New("--email must be a plain address, such as carol@example.com, " +
			"of at most 254 characters")
	}
	if strings.TrimSpace(username) == "" || len(username) > 100 {
		return errors.New("--username must not be empty, and at most 100 characters")
	}
	return nil
}

// failed reports err and returns the failure exit code.
func failed(stderr io.Writer, err error) int {
	cli.WriteString(stderr, fmt.Sprintf("ilune-server create-account: %s\n", cli.EscapeError(err)))
	return cli.ExitFailed
}
