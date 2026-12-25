// Command ilune is Ilune's scanner. It reads sources and writes or uploads their inventory. The
// control plane is ilune-server.
package main

import (
	"cmp"
	"context"
	"os"
	"os/signal"
	"syscall"
)

// version, commit and commitDate are set at build time with -ldflags -X. A release build takes them
// from the release tag, and a build from a checkout takes them from git. A plain go build does not
// set them, so it reports version dev and no commit.
var (
	version    = "dev"
	commit     = ""
	commitDate = ""
)

func main() {
	// A build where git describe failed sets an empty version. Report it as dev.
	version = cmp.Or(version, "dev")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
