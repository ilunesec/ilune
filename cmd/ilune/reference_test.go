//go:build !experimental

// The published command reference describes the release build.

package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const referenceFile = "../../docs/reference/cli.md"

// cliReference writes the command reference from the command tree, so it matches what every command
// and flag does.
func cliReference() string {
	root := newRootCmd(io.Discard, io.Discard)
	root.InitDefaultCompletionCmd()
	var b strings.Builder
	b.WriteString("# Command reference\n\n" +
		"<!-- Written from the command tree by TestCLIReferenceIsCurrent in cmd/ilune; " +
		"to change it, change the commands and run ILUNE_WRITE_REFERENCE=1 go test " +
		"./cmd/ilune -run TestCLIReferenceIsCurrent. -->\n\n" +
		"`ilune` is the scanner. Each command below shows its help, as `ilune <command> " +
		"--help` prints it.\n")
	writeCommand(&b, root)
	return b.String()
}

// writeCommand writes cmd's section, then each available subcommand's, at any
// depth, in the order Cobra lists them.
func writeCommand(b *strings.Builder, cmd *cobra.Command) {
	writeSection(b, cmd)
	for _, sub := range cmd.Commands() {
		if sub.IsAvailableCommand() {
			writeCommand(b, sub)
		}
	}
}

func writeSection(b *strings.Builder, cmd *cobra.Command) {
	b.WriteString("\n## " + cmd.CommandPath() + "\n\n")
	if cmd.Long != "" {
		b.WriteString(cmd.Long + "\n\n")
	} else {
		b.WriteString(cmd.Short + "\n\n")
	}
	b.WriteString("```text\n" + strings.TrimRight(cmd.UsageString(), "\n") + "\n```\n")
}

func TestCLIReferenceIsCurrent(t *testing.T) {
	want := cliReference()
	if os.Getenv("ILUNE_WRITE_REFERENCE") == "1" {
		if err := os.WriteFile(referenceFile, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(referenceFile)
	switch {
	case err != nil:
		t.Fatalf("read docs/reference/cli.md: %v", err)
	case string(got) != want:
		t.Errorf("docs/reference/cli.md is out of date; run ILUNE_WRITE_REFERENCE=1 go test " +
			"./cmd/ilune -run TestCLIReferenceIsCurrent")
	}
}
