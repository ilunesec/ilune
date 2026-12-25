// Command ilune-server runs Ilune's control plane: the API, the web UI and the scheduler that
// requests scans from scanners. It never scans. Scanners do that, for example ilune run beside it.
package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/integrations"
)

// version, commit and commitDate are set at build time with -ldflags -X. A release build takes them
// from the release tag, and a build from a checkout takes them from git. A plain go build does not
// set them, so it reports version dev and no commit.
var (
	version    = "dev"
	commit     = ""
	commitDate = ""
)

// connectors are the built-in connectors, by integration ID. Ingestion checks uploads against what
// they declare. The control plane never runs them.
var connectors = integrations.Connectors()

func main() {
	// A build where git describe failed sets an empty version. Report it as dev.
	version = cmp.Or(version, "dev")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run executes the command line args and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, newRootCmd(stdout, stderr), args, stderr)
}

func usageError(stderr io.Writer, err error) int {
	return cli.UsageError(stderr, "ilune-server", err)
}

func requiredDatabaseURL() (string, error) {
	url, err := cli.SecretFromEnvironment(databaseURLVariable)
	if err == nil && url == "" {
		err = fmt.Errorf("set %s%s or %s", databaseURLVariable, cli.FileSuffix,
			databaseURLVariable)
	}
	return url, err
}
