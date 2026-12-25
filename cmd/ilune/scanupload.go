package main

import (
	"context"
	"fmt"
	"io"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/internal/system"
)

// sender prepares ilune scan --upload before anything is scanned. It takes the control plane and
// token from the file's server section, and lists the sources the token may upload to. A missing
// token or an unreachable control plane therefore stops the command before it reads a source. It
// returns nil without --upload. An exit code other than ExitOK means that the command must stop.
func (o scanOptions) sender(
	ctx context.Context, file scanconfig.File, stdout, stderr io.Writer,
) (*batch, int) {
	if !o.upload {
		return nil, cli.ExitOK
	}
	up, err := serverUploader(file)
	if err != nil {
		return nil, usageError(stderr, fmt.Errorf("ilune scan --upload: %w", err))
	}
	note := func(text string) { cli.WriteString(stderr, "ilune scan: "+text+"\n") }
	sources, err := up.listSources(ctx, note)
	if err != nil {
		note(cli.EscapeError(err) + "; nothing was scanned")
		return nil, failureCode(err)
	}
	return &batch{
		command: "ilune scan", up: up, sources: sources, stdout: stdout, stderr: stderr,
	}, cli.ExitOK
}

// scanned uploads a source's stream if it was written in full, and returns the worse of the scan's
// and the upload's results. A refused or unfinished scan has nothing to send. If the command is
// stopped before the upload, the result counts as cancelled. A failed or partial scan is uploaded
// too, so the control plane records it.
func (b *batch) scanned(
	ctx context.Context, result sourceResult, entry scanconfig.Source,
) sourceResult {
	switch {
	case result.path == "":
		return result
	case ctx.Err() != nil:
		// Check this before the destination. A refusal there would look like a usage error.
		cli.WriteString(b.stderr, fmt.Sprintf("%s: %s: stopped before the upload started; "+
			"nothing was sent\n", b.command, cli.EscapeControl(result.path)))
		result.code = worse(result.code, cli.ExitCancelled)
		return result
	}
	named, err := destination(b.sources, entry)
	if err != nil {
		cli.WriteString(b.stderr, fmt.Sprintf("%s: %s: %s\n", b.command,
			cli.EscapeControl(result.path), cli.EscapeError(err)))
		result.code = worse(result.code, cli.ExitUsage)
		return result
	}
	send := *b
	send.sources = named
	result.code = worse(result.code, send.file(ctx, result.path, result.written))
	return result
}

// destination returns the Ilune source that receives the streams of a file entry. It must have the
// entry's name, integration and settings. An entry with the settings of a different source is
// refused. Its stream is then never sent to that source, and never sent for a request meant for
// this one.
func destination(sources []iluneSource, entry scanconfig.Source) ([]iluneSource, error) {
	for _, source := range sources {
		if source.Name != entry.Name || source.Integration != entry.Integration {
			continue
		}
		if name, _, same := system.Same(allIntegrations()[entry.Integration], source.Config,
			entry.Settings); !same {
			return nil, fmt.Errorf("the file's settings for %s differ from the Ilune source's "+
				"(%s); correct the entry, or the source in Ilune", entry.Name, name)
		}
		return []iluneSource{source}, nil
	}
	return nil, fmt.Errorf("no %s source named %s in Ilune that this token may upload to; "+
		"add it in Ilune, or to the scanner's sources", entry.Integration, entry.Name)
}
