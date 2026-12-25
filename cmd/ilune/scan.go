package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/integrations"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// connectors are the compiled-in connectors, by integration ID. Tests add to it.
var connectors = integrations.Connectors()

// newClient builds the signed-in client for a source entry. Tests replace it.
var newClient = integrations.NewClient

// allIntegrations returns every connector's metadata, by integration ID.
func allIntegrations() map[string]sdk.Metadata {
	return connectors.Metadata()
}

// scope turns the --area list into units of the connector.
func scope(connector sdk.Connector, list string) ([]record.Unit, error) {
	if list == "" {
		return nil, nil
	}
	kinds := map[string]sdk.UnitKind{}
	for _, unit := range connector.Metadata().Units {
		kinds[unit.ID] = unit
	}
	var units []record.Unit
	for _, name := range strings.Split(list, ",") {
		unit, err := unitNamed(kinds, strings.TrimSpace(name))
		if err != nil {
			return nil, err
		}
		units = append(units, unit)
	}
	return units, nil
}

// unitNamed resolves one --area entry: a unit kind, or kind/id for one
// instance of a fan-out kind.
func unitNamed(kinds map[string]sdk.UnitKind, name string) (record.Unit, error) {
	id, instance, hasInstance := strings.Cut(name, "/")
	kind, ok := kinds[id]
	if !ok || (hasInstance && !kind.Fanout) {
		return "", fmt.Errorf("unknown area %q; available: %s",
			name, strings.Join(slices.Sorted(maps.Keys(kinds)), ", "))
	}
	if !hasInstance {
		return kind.Instance(), nil
	}
	if instance == "" || strings.Contains(instance, "/") {
		return "", fmt.Errorf("area %q names no single instance of %s", name, id)
	}
	return kind.InstanceOf(instance), nil
}

// output is a scan's destination. It remembers the first failed write, so a
// stream that was not written in full is never reported as a success.
type output struct {
	w    io.Writer
	file *os.File // the temporary file, or nil for standard output
	path string
	err  error
	// written identifies the file once finish has put it at path.
	written os.FileInfo
}

func (o *output) Write(p []byte) (int, error) {
	n, err := o.w.Write(p)
	if err != nil && o.err == nil {
		o.err = err
	}
	return n, err
}

// openOutput opens the stream destination. A file is written beside its target
// under a temporary name, so a scan that dies or cannot finish writing leaves
// an earlier file as it was. The file is readable by its owner only, because
// the inventory is sensitive. On Windows, which has no permission bits, the
// file takes its folder's access list instead.
func openOutput(path string, stdout io.Writer) (*output, error) {
	if path == "-" {
		return &output{w: stdout}, nil
	}
	// The file is replaced by renaming over it. That would replace a device or pipe, such as
	// /dev/null, with a file that contains the inventory.
	switch info, err := os.Stat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("open output file: %w", err)
	case info.IsDir():
		return nil, fmt.Errorf("open output file: %s is a directory", path)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("open output file: %s is not a regular file; to write the "+
			"stream elsewhere, scan this source alone and redirect it, such as "+
			"--source <key> --output-dir - > %s", path, os.DevNull)
	}
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return nil, fmt.Errorf("open output file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		return nil, errors.Join(fmt.Errorf("restrict output file permissions: %w", err),
			file.Close(), os.Remove(file.Name()))
	}
	return &output{w: file, file: file, path: path}, nil
}

// finish replaces the target with the new file when every write succeeded,
// and otherwise removes the new file and returns why.
func (o *output) finish() error {
	if o.file == nil {
		return o.err
	}
	written, statErr := o.file.Stat()
	// Sync before the rename, so a crash after it cannot leave an empty or
	// truncated file in place of the earlier scan.
	if err := errors.Join(o.err, statErr, o.file.Sync(), o.file.Close()); err != nil {
		return errors.Join(err, os.Remove(o.file.Name()))
	}
	if err := os.Rename(o.file.Name(), o.path); err != nil {
		return errors.Join(fmt.Errorf("replace %s: %w", o.path, err), os.Remove(o.file.Name()))
	}
	o.written = written
	return nil
}

// discard removes the new file, leaving any earlier one as it was.
func (o *output) discard() error {
	if o.file == nil {
		return nil
	}
	return errors.Join(o.file.Close(), os.Remove(o.file.Name()))
}

func usageError(stderr io.Writer, err error) int {
	return cli.UsageError(stderr, "ilune", err)
}
