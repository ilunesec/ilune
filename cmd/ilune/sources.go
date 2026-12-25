package main

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ilunesec/ilune/internal/integrations"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
)

// sourceFlags are the flags that choose the file and the sources in it.
type sourceFlags struct {
	config  string
	sources []string
	// set is the command's flag set, to tell --source "" from no --source.
	set *pflag.FlagSet
}

// add declares --config and --source on cmd. Shell completion for --source offers the keys of the
// configuration file.
func (f *sourceFlags) add(cmd *cobra.Command) {
	f.set = cmd.Flags()
	f.set.StringVarP(&f.config, "config", "c", "", "the scanner configuration "+
		"(default $"+scanconfig.Variable+", else ~/.config/ilune/ilune.yaml)")
	f.set.StringSliceVarP(&f.sources, "source", "s", nil, "the sources to use, by key: "+
		"all, a key, keys separated by commas, or the flag repeated (default all)")
	// The flag is declared just above, so registering its completion cannot fail.
	_ = cmd.RegisterFlagCompletionFunc("source", f.complete)
}

// selected returns the sources --source names, sorted by key.
func (f sourceFlags) selected() ([]scanconfig.Source, error) {
	_, sources, err := f.load()
	return sources, err
}

// load loads the configuration file, and returns it with the sources --source names, sorted by key.
func (f sourceFlags) load() (scanconfig.File, []scanconfig.Source, error) {
	if f.set != nil && f.set.Changed("source") && len(f.sources) == 0 {
		return scanconfig.File{}, nil, errors.New("--source is empty; name a key, or all")
	}
	file, err := loadConfig(f.config)
	if err != nil {
		return scanconfig.File{}, nil, err
	}
	keys := slices.Sorted(maps.Keys(file.Sources))
	wanted, err := selection(f.sources, keys)
	if err != nil {
		return scanconfig.File{}, nil, err
	}
	sources := make([]scanconfig.Source, 0, len(wanted))
	for _, key := range keys {
		if slices.Contains(wanted, key) {
			sources = append(sources, file.Sources[key])
		}
	}
	return file, sources, nil
}

// selection turns --source values, which pflag has already split at commas, into keys. It returns
// every key for no value or all, and otherwise the named keys. It checks every value, even if all
// is among them, so all never hides a misspelt key. load keeps each key once.
func selection(values, keys []string) ([]string, error) {
	var wanted []string
	all := len(values) == 0
	for _, key := range values {
		key = strings.TrimSpace(key)
		switch {
		case key == scanconfig.AllSources:
			all = true
		case key == "":
			return nil, errors.New("--source has an empty key, as from a doubled or trailing comma")
		case !slices.Contains(keys, key):
			return nil, fmt.Errorf("the scanner configuration has no source %q; it has: %s",
				key, strings.Join(keys, ", "))
		default:
			wanted = append(wanted, key)
		}
	}
	if all {
		return keys, nil
	}
	return wanted, nil
}

// complete suggests all and the file's keys for the last part of a comma-separated --source value.
// It suggests nothing if the file cannot be read.
func (f *sourceFlags) complete(
	_ *cobra.Command, _ []string, toComplete string,
) ([]string, cobra.ShellCompDirective) {
	file, err := loadConfig(f.config)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	done, _ := cutLast(toComplete, ",")
	options := []string{scanconfig.AllSources}
	for _, key := range slices.Sorted(maps.Keys(file.Sources)) {
		options = append(options, done+key)
	}
	return options, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
}

// cutLast splits text after the last sep, keeping sep with the first part.
func cutLast(text, sep string) (string, string) {
	index := strings.LastIndex(text, sep)
	if index < 0 {
		return "", text
	}
	return text[:index+len(sep)], text[index+len(sep):]
}

// prepared is everything a scan or check of one source needs, resolved before
// anything is read.
type prepared struct {
	connector sdk.Connector
	config    map[string]string
	client    *http.Client
}

// prepareSource builds the source's connector and the client that signs in
// with the entry's credential. The entry's settings are the source's settings.
func prepareSource(source scanconfig.Source) (prepared, error) {
	build, ok := connectors[source.Integration]
	if !ok {
		return prepared{}, fmt.Errorf("this ilune has no integration %q", source.Integration)
	}
	connector := build()
	client, err := newClient(source, connector.Metadata().SignIn)
	if err != nil {
		return prepared{}, err
	}
	return prepared{connector: connector, config: maps.Clone(source.Settings), client: client}, nil
}

// loadConfig reads and validates the scanner configuration that flag, or the
// environment, names.
func loadConfig(flag string) (scanconfig.File, error) {
	return integrations.LoadConfig(flag, allIntegrations())
}
