// Package cli holds the command line code that ilune and ilune-server share, such
// as exit codes, error messages, terminal escaping and reading secrets.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/record"
)

// Exit codes. The code after a scan shows how the scan ended.
const (
	ExitOK        = 0
	ExitFailed    = 1
	ExitPartial   = 2
	ExitUsage     = 3
	ExitCancelled = 130
)

// ExitError means that a command has already reported its error. Code is the
// exit code to use.
type ExitError struct{ Code int }

func (e ExitError) Error() string { return fmt.Sprintf("exit code %d", e.Code) }

// ExitWith returns the error that makes a command exit with code, or nil for
// ExitOK.
func ExitWith(code int) error {
	if code == ExitOK {
		return nil
	}
	return ExitError{Code: code}
}

// Execute runs the command and returns the exit code. Errors from Cobra itself,
// such as an unknown flag, are reported as usage errors with the command's
// help.
func Execute(ctx context.Context, root *cobra.Command, args []string, stderr io.Writer) int {
	// Without this, Cobra exits if the program is started from Windows
	// Explorer.
	cobra.MousetrapHelpText = ""
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	if exit, ok := errors.AsType[ExitError](err); ok {
		return exit.Code
	}
	path := root.CommandPath()
	if cmd, _, findErr := root.Find(args); findErr == nil {
		path = cmd.CommandPath()
	}
	WriteString(stderr, fmt.Sprintf("%s\nNothing was done. Run '%s --help' for usage.\n",
		EscapeError(err), path))
	return ExitUsage
}

// UsageError prints err with a hint to run help, and returns ExitUsage.
func UsageError(stderr io.Writer, program string, err error) int {
	WriteString(stderr, fmt.Sprintf("%s\nNothing was done. Run '%s help' for usage.\n",
		EscapeError(err), program))
	return ExitUsage
}

// NoArgs refuses arguments. Cobra's own check would call an argument an unknown
// subcommand.
func NoArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	return nil
}

// WriteString ignores write errors, because there is nowhere left to report
// them.
func WriteString(w io.Writer, s string) {
	_, _ = io.WriteString(w, s)
}

// OutcomeCode returns the exit code for how a scan ended.
func OutcomeCode(outcome record.Outcome) int {
	switch outcome {
	case record.OutcomeComplete, record.OutcomeCompleteWithWarnings:
		return ExitOK
	case record.OutcomePartial:
		return ExitPartial
	case record.OutcomeCancelled:
		return ExitCancelled
	case record.OutcomeFailed:
		return ExitFailed
	default:
		return ExitFailed
	}
}
