// Package discovery is the Ilune discovery runtime. It runs one connector for
// one request and writes the record stream.
//
// The runtime, not the connector, guarantees the shape of the stream:
//
//   - a header comes first
//   - a connector can add only records that it declares
//   - there is exactly one coverage assertion for every requested unit
//     instance
//   - the trailer's outcome comes from those assertions
package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// ErrInvalidRequest means that a scan was refused before anything was read or
// written, because the connector, configuration or scope was invalid.
var ErrInvalidRequest = errors.New("invalid scan request")

// Scan is one discovery request.
type Scan struct {
	Connector sdk.Connector
	// Config is the source's settings. It must hold no secrets, because it is
	// written to the stream header.
	Config map[string]string
	// Scope limits the scan to these unit instances. Empty means every unit
	// kind that the connector declares.
	Scope []record.Unit
	// HTTP is the authorised client handed to the connector.
	HTTP *http.Client
	// Out receives the record stream.
	Out io.Writer
	// Version is the runtime version written to the header.
	Version string
	// Origin, if set, is where the scanner ran. It is written to the header.
	Origin *record.ScanOrigin
	// Now returns the current time. It defaults to time.Now.
	Now func() time.Time
	// Observe, if set, is called with every line after it is written, for
	// progress and warnings. It must not block.
	Observe func(record.Line)
}

// Validate runs the same checks that Run runs before it writes anything, so
// that a caller can refuse a scan before it opens the output. The error wraps
// ErrInvalidRequest.
func Validate(scan Scan) error {
	_, _, err := resolve(scan.Connector.Metadata(), scan)
	return err
}

// resolve checks the connector's metadata and the request, and returns the
// configuration and units the scan will use.
func resolve(
	meta sdk.Metadata, scan Scan,
) (map[string]string, map[record.Unit]sdk.UnitKind, error) {
	if err := meta.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	config, err := resolveConfig(meta, scan.Config)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	units, err := resolveScope(meta, scan.Scope)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return config, units, nil
}

// Run executes a scan and writes its stream to scan.Out.
//
// If the request is refused, Run writes nothing and returns an error that wraps
// ErrInvalidRequest. Otherwise it returns the run's outcome, and an error if
// the connector failed or the stream could not be written.
func Run(ctx context.Context, scan Scan) (record.Outcome, error) {
	now := scan.Now
	if now == nil {
		now = time.Now
	}
	meta := scan.Connector.Metadata()
	config, units, err := resolve(meta, scan)
	if err != nil {
		return "", err
	}
	scope := slices.Sorted(maps.Keys(units))

	emit := newEmitter(meta, units, scan.Out, scan.Observe)
	header := record.Header{
		Type:      record.TypeHeader,
		Schema:    record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: meta.ID, Version: meta.Version},
		Runtime:   scan.Version,
		Source:    config,
		Scope:     scope,
		StartedAt: now().UTC(),
		Origin:    scan.Origin,
	}
	if err := emit.write(header); err != nil {
		return record.OutcomeFailed, err
	}

	request := sdk.Request{
		Config: maps.Clone(config), Scope: scope,
		HTTP: ReadOnly(scan.HTTP, meta.ReadOnlyPosts, meta.ReadOnlyTargets),
	}
	discoverErr := scan.Connector.Discover(ctx, request, emit)
	cancelled := ctx.Err() != nil
	if discoverErr != nil && !cancelled {
		discoverErr = fmt.Errorf("connector %q: %w", meta.ID, discoverErr)
	} else {
		discoverErr = nil
	}

	outcome, err := emit.finish(scope, finishState{
		failed:       discoverErr != nil,
		signInFailed: errors.As(discoverErr, new(*fetch.SignInError)),
		cancelled:    cancelled,
		finishedAt:   now().UTC(),
	})
	return outcome, errors.Join(discoverErr, err)
}

// resolveConfig applies defaults and rejects missing and unknown settings.
func resolveConfig(meta sdk.Metadata, given map[string]string) (map[string]string, error) {
	config := map[string]string{}
	known := map[string]bool{}
	var problems []string
	for _, field := range meta.Config {
		known[field.Name] = true
		value := given[field.Name]
		if value == "" {
			value = field.Default
		}
		if value == "" && field.Required {
			problems = append(problems, fmt.Sprintf("%q is required (%s)", field.Name, field.Help))
		}
		if value != "" {
			config[field.Name] = value
		}
	}
	problems = append(problems, unknownSettings(known, given)...)
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("configuration for connector %q: %s",
			meta.ID, strings.Join(problems, "; "))
	}
	return config, nil
}

func unknownSettings(known map[string]bool, given map[string]string) []string {
	var problems []string
	for name := range given {
		if !known[name] {
			problems = append(problems, fmt.Sprintf("%q is not a setting of this connector", name))
		}
	}
	return problems
}

// resolveScope maps the requested units to unit kinds. An empty request means
// every unit kind. A fan-out kind is requested as kind/* or as one instance,
// kind/id. Either one also adds its discovery unit.
func resolveScope(
	meta sdk.Metadata, requested []record.Unit,
) (map[record.Unit]sdk.UnitKind, error) {
	declared := map[record.Unit]sdk.UnitKind{}
	for _, unit := range meta.Units {
		declared[unit.Instance()] = unit
	}
	if len(requested) == 0 {
		return declared, nil
	}
	scope := map[record.Unit]sdk.UnitKind{}
	for _, unit := range requested {
		kind, err := kindFor(meta, declared, unit)
		if err != nil {
			return nil, err
		}
		scope[unit] = kind
		if discovery, ok := meta.DiscoveryOf(kind); kind.Fanout && ok {
			scope[discovery.Instance()] = discovery
		}
	}
	return scope, nil
}

// kindFor returns the unit kind a requested unit belongs to: a declared unit,
// a whole fan-out kind (kind/*), or a valid instance of a fan-out kind.
func kindFor(
	meta sdk.Metadata, declared map[record.Unit]sdk.UnitKind, unit record.Unit,
) (sdk.UnitKind, error) {
	if kind, ok := declared[unit]; ok {
		return kind, nil
	}
	kind, ok := meta.UnitKindOf(unit)
	if !ok {
		names := slices.Sorted(maps.Keys(declared))
		return sdk.UnitKind{}, fmt.Errorf("connector %q has no coverage unit %q; it has: %v",
			meta.ID, unit, names)
	}
	if err := validInstance(unit); err != nil {
		return sdk.UnitKind{}, fmt.Errorf("coverage unit %q is not a valid instance of %s: %w",
			unit, kind.ID, err)
	}
	return kind, nil
}

// validInstance checks a fan-out instance the way the record schema will, so a
// malformed one is refused before the scan starts.
func validInstance(unit record.Unit) error {
	probe := record.Coverage{
		Type: record.TypeCoverage, Assertion: record.Assertion{Unit: unit, Status: record.StatusComplete},
	}
	return probe.Validate()
}
