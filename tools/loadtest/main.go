// Command loadtest generates a large synthetic Microsoft Entra ID scan, uploads it and a changed
// second scan to a control plane through its API, and times the list queries the web app makes. It
// also times scan requests. Use it on a throwaway control plane only, because it adds a source.
//
// Usage:
//
//	loadtest generate [flags] -out scan.ndjson
//	loadtest run -server http://127.0.0.1:18080 [flags]
//	loadtest measure -server http://127.0.0.1:18080 [flags]
//
// run and measure read an Operator's or Administrator's API token from ILUNE_TOKEN_FILE or
// ILUNE_TOKEN.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "loadtest:", err)
		os.Exit(1)
	}
}

const usage = "usage: loadtest generate|run|measure [flags]; -h after one lists its flags"

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "generate":
		return generate(args[1:], out)
	case "run":
		return runAll(ctx, args[1:], out)
	case "measure":
		return measureOnly(ctx, args[1:], out)
	default:
		return fmt.Errorf("unknown command %q; %s", args[0], usage)
	}
}

// options are the flags the commands share.
type options struct {
	shape  shape
	server string
	source string
	plan   plan
}

func (o *options) addShape(set *flag.FlagSet) {
	set.IntVar(&o.shape.identities, "identities", 100_000, "identities in the first scan")
	set.IntVar(&o.shape.records, "records", 1_000_000, "other records in the first scan: "+
		"credentials, relationships and usage")
	set.Uint64Var(&o.shape.seed, "seed", 1, "the seed every record is drawn from")
}

func (o *options) addServer(set *flag.FlagSet) {
	set.StringVar(&o.server, "server", "http://127.0.0.1:18080", "the control plane's address")
	set.StringVar(&o.source, "source", "loadtest-entra", "the source to upload to")
	set.IntVar(&o.plan.calls, "calls", 40, "timed calls of each query")
	set.IntVar(&o.plan.warmup, "warmup", 2, "untimed calls of each query before the timed ones")
	set.DurationVar(&o.plan.budget, "budget", time.Minute, "time after which a slow query "+
		"stops being called, once it has had 5 timed calls")
}

// check refuses a plan that would time nothing.
func (o *options) check() error {
	if o.plan.calls < 1 || o.plan.warmup < 0 {
		return fmt.Errorf("-calls must be at least 1 and -warmup at least 0; got %d and %d",
			o.plan.calls, o.plan.warmup)
	}
	return nil
}

// checkRun also refuses a shape that cannot be drawn.
func (o *options) checkRun() error {
	if err := o.check(); err != nil {
		return err
	}
	_, err := o.shape.counts()
	return err
}

// today returns the start of the current UTC day. Record times are drawn around it, so the two
// scans of one run draw the same records.
func today() time.Time {
	return time.Now().UTC().Truncate(24 * time.Hour)
}

func generate(args []string, out io.Writer) error {
	var o options
	set := flag.NewFlagSet("generate", flag.ContinueOnError)
	o.addShape(set)
	scan := set.Int("scan", 1, "which scan to write: 1, or 2 for the changed second scan")
	path := set.String("out", "", "the file to write")
	if err := set.Parse(args); err != nil {
		return err
	}
	if *path == "" || (*scan != 1 && *scan != 2) {
		return errors.New("generate needs -out and a -scan of 1 or 2")
	}
	got, err := writeFile(*path, o.shape, *scan, today())
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "wrote %d records to %s: %v\n", got.total, *path, got.records)
	return nil
}

func writeFile(path string, s shape, scan int, base time.Time) (written, error) {
	file, err := os.Create(filepath.Clean(path))
	if err != nil {
		return written{}, fmt.Errorf("create the scan file: %w", err)
	}
	got, err := writeScan(file, s, scan, base)
	return got, errors.Join(err, file.Close())
}
