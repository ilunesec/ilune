package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
)

// healthcheckTimeout bounds one readiness check. A container runtime runs it often, so it must not
// hang.
const healthcheckTimeout = 3 * time.Second

// newHealthcheckCmd returns healthcheck, which asks the control plane on this machine whether it is
// ready. It is for container health checks, because the image has no shell or curl.
func newHealthcheckCmd() *cobra.Command {
	var address string
	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Exit 0 if the control plane on this machine is ready, 1 if not",
		Long: "Exit 0 if the control plane at the loopback address is ready, 1 if not. " +
			"For container health checks.",
		Args: cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cli.ExitWith(healthcheck(cmd.Context(), address, cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&address, "address", "127.0.0.1:8080",
		"loopback address the control plane listens on, such as 127.0.0.1:8080 or [::1]:8080")
	return cmd
}

// healthcheck asks the control plane at address whether it is ready.
func healthcheck(ctx context.Context, address string, stderr io.Writer) int {
	// Do not repeat the value in errors. A mistyped address could contain a password.
	readyz, ok := loopbackReadyz(address)
	if !ok {
		return usageError(stderr, errBadAddress)
	}
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, readyz, nil)
	if err != nil {
		return usageError(stderr, errBadAddress)
	}
	// /readyz itself must answer 200. A redirect to another page does not count as ready.
	response, err := cli.NoRedirectClient().Do(request)
	if err != nil {
		cli.WriteString(stderr, fmt.Sprintf("ilune-server healthcheck: %v\n", err))
		return cli.ExitFailed
	}
	defer response.Body.Close() //nolint:errcheck // Only the status matters.
	if response.StatusCode != http.StatusOK {
		cli.WriteString(stderr, fmt.Sprintf("ilune-server healthcheck: not ready: HTTP %d\n",
			response.StatusCode))
		return cli.ExitFailed
	}
	return cli.ExitOK
}

// errBadAddress says what --address accepts. It does not repeat the value.
var errBadAddress = errors.New(
	"--address must be a loopback host and port, such as 127.0.0.1:8080, [::1]:8080 or localhost:8080")

// loopbackReadyz returns the /readyz URL for address. It returns false unless address is a loopback
// host and a port, so that the check stays on this machine. It builds the URL from the parsed
// parts, so nothing else in address can change where the request goes.
func loopbackReadyz(address string) (string, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", false
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", false
	}
	hostPort := net.JoinHostPort(host, strconv.FormatUint(number, 10))
	return (&url.URL{Scheme: "http", Host: hostPort, Path: "/readyz"}).String(), true
}
