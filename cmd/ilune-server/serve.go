package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/scheduler"
	"github.com/ilunesec/ilune/internal/server"
	"github.com/ilunesec/ilune/internal/signin"
	"github.com/ilunesec/ilune/internal/store"
)

const (
	// databaseURLVariable holds the database connection string. databaseURLVariable+"_FILE" can
	// name a file that holds it instead. There is no flag for it, because it contains a password.
	databaseURLVariable = "ILUNE_DATABASE_URL"
	shutdownTimeout     = 10 * time.Second
)

// serveConfig is the control plane's configuration, from the environment.
type serveConfig struct {
	databaseURL    string
	oidc           access.OIDCConfig
	allowedOrigins []string
	// trustedProxies are the reverse proxies that Ilune trusts to give a caller's address.
	trustedProxies []netip.Prefix
	// dex is how to connect to the bundled Dex's gRPC API, for local accounts. Addr is empty when
	// local accounts are not configured.
	dex dexadmin.Config
	// webDir is the folder with the built web UI. It is empty if the UI is hosted elsewhere.
	webDir string
	// requireTOTP is true if local accounts must give a one-time code at sign-in. Dex reads the
	// same setting and enforces it. Ilune only reports it.
	requireTOTP bool
}

// loadServeConfig reads the control plane's configuration from the environment
// and refuses it when a required setting is missing.
func loadServeConfig() (serveConfig, error) {
	databaseURL, err := cli.SecretFromEnvironment(databaseURLVariable)
	if err != nil {
		return serveConfig{}, fmt.Errorf("ilune-server: %w", err)
	}
	config := serveConfig{
		databaseURL: databaseURL,
		oidc: access.OIDCConfig{
			Issuer:   os.Getenv("ILUNE_OIDC_ISSUER"),
			Audience: os.Getenv("ILUNE_OIDC_AUDIENCE"),
			KeysURL:  os.Getenv("ILUNE_OIDC_KEYS_URL"),
		},
		allowedOrigins: server.ParseOrigins(os.Getenv("ILUNE_ALLOWED_ORIGINS")),
		webDir:         os.Getenv("ILUNE_WEB_DIR"),
		dex: dexadmin.Config{
			Addr:     os.Getenv("ILUNE_DEX_GRPC_ADDR"),
			CAFile:   os.Getenv("ILUNE_DEX_GRPC_CA"),
			CertFile: os.Getenv("ILUNE_DEX_GRPC_CERT"),
			KeyFile:  os.Getenv("ILUNE_DEX_GRPC_KEY"),
		},
	}
	trusted, err := server.ParseTrustedProxies(os.Getenv("ILUNE_TRUSTED_PROXIES"))
	if err != nil {
		return serveConfig{}, fmt.Errorf("ilune-server: %w", err)
	}
	config.trustedProxies = trusted
	if config.requireTOTP, err = parseRequireTOTP(os.Getenv(requireTOTPVariable)); err != nil {
		return serveConfig{}, fmt.Errorf("ilune-server: %w", err)
	}
	var missing []string
	for name, value := range map[string]string{
		databaseURLVariable + cli.FileSuffix + " or " + databaseURLVariable: config.databaseURL,
		"ILUNE_OIDC_ISSUER":   config.oidc.Issuer,
		"ILUNE_OIDC_AUDIENCE": config.oidc.Audience,
	} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return serveConfig{}, fmt.Errorf("ilune-server: set %s", strings.Join(missing, ", "))
	}
	return config, checkDexConfig(config.dex)
}

// requireTOTPVariable is the setting Dex's configuration also reads, so the
// two agree when given the same value.
const requireTOTPVariable = "ILUNE_REQUIRE_TOTP"

// parseRequireTOTP reads ILUNE_REQUIRE_TOTP. It accepts true, false or unset, which means false. It
// refuses anything else, because Dex would read a typo as false.
func parseRequireTOTP(value string) (bool, error) {
	switch value {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true or false, not %q", requireTOTPVariable, value)
	}
}

// runServe runs the control plane until ctx is cancelled or the server fails, and returns the exit
// code. A configuration error returns the usage exit code.
func runServe(ctx context.Context, listen string, stderr io.Writer) int {
	config, err := loadServeConfig()
	if err != nil {
		return usageError(stderr, err)
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	// Log the build first, so that every later line can be matched to it, a failed migration
	// included.
	logger.Info("control plane starting", "version", version, "commit", commit,
		"commit_date", commitDate)
	if err := serve(ctx, logger, config, listen); err != nil {
		logger.Error("control plane stopped", "error", err)
		return cli.ExitFailed
	}
	return cli.ExitOK
}

// serve prepares the database and sign-in, then serves on listen, with the scheduler beside it,
// until ctx is cancelled or the server fails.
func serve(ctx context.Context, logger *slog.Logger, config serveConfig, listen string) error {
	// No upload is running yet, so every spool file left in TMPDIR is stale.
	ingest.RemoveStaleSpools(logger)
	database, err := store.Open(ctx, config.databaseURL)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.Migrate(ctx); err != nil {
		return err
	}
	workspace, err := database.EnsureWorkspace(ctx, store.DefaultWorkspace)
	if err != nil {
		return err
	}
	accessService, signIn, closeAccounts, err := startAccess(ctx, logger, config, database,
		workspace)
	if err != nil {
		return err
	}
	defer closeAccounts()
	ingestService := &ingest.Service{Store: database, Metadata: connectors.Find, Logger: logger}
	handler, err := controlPlaneHandler(config, server.Config{
		Database: database, Access: accessService, Ingest: ingestService,
		Connectors: connectors.List(), AllowedOrigins: config.allowedOrigins,
		TrustedProxies: config.trustedProxies, SignIn: signIn, RequireTOTP: config.requireTOTP,
		Logger: logger,
		Build:  server.Build{Version: version, Commit: commit, CommitDate: commitDate},
	})
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listen, err)
	}
	httpServer := &http.Server{
		Handler: handler,
		// These timeouts suit API calls. The server extends them for an authenticated upload.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      server.WriteTimeout,
		IdleTimeout:       2 * time.Minute,
	}
	logger.Info("control plane listening", "address", listener.Addr().String())
	return serveUntilDone(ctx, httpServer, listener, func(ctx context.Context) <-chan struct{} {
		return startScheduler(ctx, logger, scheduler.Config{
			Store: database, Workspace: workspace, Logger: logger,
		})
	})
}

// serveUntilDone serves until ctx ends or the server fails, with the scheduler that start starts.
// In both cases it stops the scheduler and waits for it before it returns, so the database stays
// open while the scheduler works. The scheduler has its own context. With ctx alone, a server that
// failed would leave serveUntilDone waiting for ever.
func serveUntilDone(
	ctx context.Context, httpServer *http.Server, listener net.Listener,
	start func(context.Context) <-chan struct{},
) error {
	schedulerCtx, stopScheduler := context.WithCancel(ctx)
	defer stopScheduler()
	stopped := start(schedulerCtx)
	err := runUntilDone(ctx, httpServer, listener)
	stopScheduler()
	<-stopped
	return err
}

// startAccess sets up sign-in, local accounts and sign-in providers, and logs
// how to get a bootstrap token while the workspace has no administrator.
// Without the bundled provider the sign-in service is nil. The returned
// function closes the link to the bundled provider.
func startAccess(
	ctx context.Context, logger *slog.Logger, config serveConfig, database *store.Store,
	workspace uuid.UUID,
) (*access.Service, *signin.Service, func(), error) {
	verifier, err := access.NewOIDCVerifier(ctx, config.oidc)
	if err != nil {
		return nil, nil, nil, err
	}
	service := &access.Service{Store: database, Verifier: verifier, Workspace: workspace}
	dex, closeAccounts, err := attachLocalAccounts(service, config)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := announceBootstrapNeeded(ctx, service, logger); err != nil {
		closeAccounts()
		return nil, nil, nil, err
	}
	var signIn *signin.Service
	if dex != nil {
		signIn = &signin.Service{Dex: dex, Issuer: config.oidc.Issuer}
		stopCheck := startCallbackCheck(ctx, logger, signIn, callbackCheck)
		closeDex := closeAccounts
		closeAccounts = func() {
			stopCheck()
			closeDex()
		}
	}
	return service, signIn, closeAccounts, nil
}

// controlPlaneHandler serves the API, and also the web UI if ILUNE_WEB_DIR names a build of it.
// Without it, the UI is hosted elsewhere.
func controlPlaneHandler(config serveConfig, api server.Config) (http.Handler, error) {
	if config.webDir != "" {
		// The web UI signs in with an ID token. The audience of that token is the client ID.
		web, err := server.WebApp(config.webDir, server.WebConfig{
			Issuer: config.oidc.Issuer, ClientID: config.oidc.Audience,
		})
		if err != nil {
			return nil, err
		}
		api.Web = web
	}
	return server.New(api)
}

// startScheduler runs the scheduler until ctx ends. It returns a channel that is closed once the
// scheduler has stopped. The control plane never scans. The scheduler only requests scans from
// scanners.
func startScheduler(
	ctx context.Context, logger *slog.Logger, config scheduler.Config,
) <-chan struct{} {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := scheduler.Run(ctx, config); err != nil {
			logger.Error("the scheduler stopped", "error", err)
		}
	}()
	return stopped
}

// announceBootstrapNeeded logs how to get a bootstrap token, while the workspace has no
// administrator. It never logs a token, because anyone who reads the log and can sign in could
// claim the role with it. The token goes only to the terminal of the operator who runs the
// bootstrap-token command.
//
// It also replaces any unclaimed token with one that nobody sees. Earlier versions printed the
// token to the log, where someone may still read it.
func announceBootstrapNeeded(
	ctx context.Context, service *access.Service, logger *slog.Logger,
) error {
	unseen, err := service.IssueBootstrapToken(ctx)
	if err != nil || unseen == "" {
		return err
	}
	logger.Info("no administrator exists yet: run ilune-server bootstrap-token where the "+
		"control plane runs, sign in to the web UI and claim the role with the token it prints",
		"compose_command", bootstrapTokenCommand)
	return nil
}

// runUntilDone serves until ctx is cancelled or the server fails. On cancel it shuts down
// gracefully.
func runUntilDone(ctx context.Context, httpServer *http.Server, listener net.Listener) error {
	failed := make(chan error, 1)
	go func() { failed <- httpServer.Serve(listener) }()
	select {
	case err := <-failed:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shut down: %w", err)
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

// checkDexConfig accepts all four ILUNE_DEX_GRPC_* settings or none of them. Local accounts need
// Dex's address and the files for mutual TLS.
func checkDexConfig(config dexadmin.Config) error {
	settings := map[string]string{
		"ILUNE_DEX_GRPC_ADDR": config.Addr, "ILUNE_DEX_GRPC_CA": config.CAFile,
		"ILUNE_DEX_GRPC_CERT": config.CertFile, "ILUNE_DEX_GRPC_KEY": config.KeyFile,
	}
	var set, unset []string
	for name, value := range settings {
		if value == "" {
			unset = append(unset, name)
		} else {
			set = append(set, name)
		}
	}
	if len(set) == 0 || len(unset) == 0 {
		return nil
	}
	slices.Sort(unset)
	return fmt.Errorf("ilune-server: local accounts need every ILUNE_DEX_GRPC_* setting; "+
		"also set %s, or unset the others", strings.Join(unset, ", "))
}

// attachLocalAccounts connects the access service to Dex for local accounts,
// when they are configured, and returns the client and how to disconnect. The
// client is nil when Dex is not configured.
func attachLocalAccounts(
	service *access.Service, config serveConfig,
) (*dexadmin.Client, func(), error) {
	if config.dex.Addr == "" {
		return nil, func() {}, nil
	}
	accounts, err := dexadmin.Dial(config.dex)
	if err != nil {
		return nil, nil, err
	}
	service.Accounts, service.AccountsIssuer = accounts, config.oidc.Issuer
	return accounts, func() { _ = accounts.Close() }, nil
}
