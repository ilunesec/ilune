package discovery

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Reasons the runtime gives when it has to assert coverage for a connector.
const (
	reasonNoAssertion    = "no_assertion"
	reasonConnectorError = "connector_error"
	reasonCancelled      = "cancelled"
)

// emitter is the sdk.Emitter given to a connector. It rejects what the
// connector did not declare, and counts what the trailer needs.
type emitter struct {
	mu      sync.Mutex
	encoder *record.Encoder
	meta    sdk.Metadata
	units   map[record.Unit]sdk.UnitKind
	// announced lists the fan-out instances the connector named, in order.
	announced  []record.Unit
	asserted   map[record.Unit]bool
	assertions []record.Assertion
	counts     map[record.Type]int
	warnings   int
	out        *failFastWriter
	observe    func(record.Line)
}

// failFastWriter keeps the first write error and refuses later writes, so that
// nothing is added to a broken output.
type failFastWriter struct {
	w   io.Writer
	err error
}

func (f *failFastWriter) Write(data []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	n, err := f.w.Write(data)
	f.err = err
	return n, err
}

func newEmitter(
	meta sdk.Metadata, units map[record.Unit]sdk.UnitKind, out io.Writer, observe func(record.Line),
) *emitter {
	writer := &failFastWriter{w: out}
	return &emitter{
		out:      writer,
		observe:  observe,
		encoder:  record.NewEncoder(writer),
		meta:     meta,
		units:    units,
		asserted: map[record.Unit]bool{},
		counts:   map[record.Type]int{},
	}
}

// write validates and encodes a line. Once the output has failed, it refuses
// every later line.
func (e *emitter) write(line record.Line) error {
	if e.out.err != nil {
		return fmt.Errorf("write %s line: %w", line.LineType(), e.out.err)
	}
	if err := e.encoder.Encode(line); err != nil {
		return err
	}
	if e.observe != nil {
		e.observe(line)
	}
	return nil
}

// data is the part of a data record that the runtime checks before writing it.
type data struct {
	line       record.Line
	unit       record.Unit
	key        string
	attributes map[string]any
}

func (e *emitter) emit(d data) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	recordType := d.line.LineType()
	if err := e.admit(d, recordType); err != nil {
		return fmt.Errorf("rejected %s %q: %w", recordType, d.key, err)
	}
	if err := e.write(d.line); err != nil {
		return err
	}
	e.counts[recordType]++
	return nil
}

func (e *emitter) admit(d data, recordType record.Type) error {
	kind, ok := e.units[d.unit]
	if !ok {
		return fmt.Errorf("coverage unit %q is not in the requested scope", d.unit)
	}
	if e.asserted[d.unit] {
		return fmt.Errorf("coverage for unit %q was already asserted", d.unit)
	}
	if !slices.Contains(kind.Produces, recordType) {
		return fmt.Errorf("unit %q does not declare %s records", d.unit, recordType)
	}
	if rel, ok := d.line.(record.Relationship); ok && !kind.Emits(rel.Rel) {
		return fmt.Errorf("unit %q does not declare %s relationships", d.unit, rel.Rel)
	}
	namespace, _, _ := strings.Cut(d.key, ":")
	if !slices.Contains(e.meta.Namespaces, namespace) {
		return fmt.Errorf("key namespace %q is not declared by the connector", namespace)
	}
	return e.meta.CheckAttributes(recordType, d.attributes)
}

// Identity implements sdk.Emitter.
func (e *emitter) Identity(identity record.Identity) error {
	identity.Type = record.TypeIdentity
	identity, _ = record.Bounded(identity).(record.Identity)
	if !slices.Contains(e.meta.IdentityKinds, identity.Kind) {
		return fmt.Errorf("rejected identity %q: kind %q is not declared by the connector",
			identity.Key, identity.Kind)
	}
	return e.emit(data{identity, identity.Unit, identity.Key, identity.Attributes})
}

// Credential implements sdk.Emitter.
func (e *emitter) Credential(credential record.Credential) error {
	credential.Type = record.TypeCredential
	credential, _ = record.Bounded(credential).(record.Credential)
	return e.emit(data{credential, credential.Unit, credential.Key, credential.Attributes})
}

// SecretEntry implements sdk.Emitter.
func (e *emitter) SecretEntry(entry record.SecretEntry) error {
	entry.Type = record.TypeSecretEntry
	entry, _ = record.Bounded(entry).(record.SecretEntry)
	return e.emit(data{entry, entry.Unit, entry.Key, entry.Attributes})
}

// Relationship implements sdk.Emitter.
func (e *emitter) Relationship(relationship record.Relationship) error {
	relationship.Type = record.TypeRelationship
	relationship, _ = record.Bounded(relationship).(record.Relationship)
	return e.emit(data{
		relationship, relationship.Unit, relationship.Key, relationship.Attributes,
	})
}

// Usage implements sdk.Emitter.
func (e *emitter) Usage(usage record.Usage) error {
	usage.Type = record.TypeUsage
	return e.emit(data{usage, usage.Unit, usage.Key, nil})
}

// Coverage implements sdk.Emitter.
func (e *emitter) Coverage(assertion record.Assertion) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.assert(assertion)
}

func (e *emitter) assert(assertion record.Assertion) error {
	if _, ok := e.units[assertion.Unit]; !ok {
		return fmt.Errorf("rejected coverage: unit %q is not in the requested scope", assertion.Unit)
	}
	if e.asserted[assertion.Unit] {
		return fmt.Errorf("rejected coverage: unit %q was already asserted", assertion.Unit)
	}
	if err := e.write(record.Coverage{Type: record.TypeCoverage, Assertion: assertion}); err != nil {
		return err
	}
	e.asserted[assertion.Unit] = true
	e.assertions = append(e.assertions, assertion)
	return nil
}

// Instance implements sdk.Emitter. An instance is in scope when its kind was
// requested as kind/*, or the instance itself was requested.
func (e *emitter) Instance(kindID, id string) (record.Unit, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	kind, ok := e.fanoutKind(kindID)
	if !ok {
		return "", fmt.Errorf("unit %q is not a declared fan-out kind", kindID)
	}
	unit := kind.InstanceOf(id)
	if err := validInstance(unit); err != nil {
		return "", fmt.Errorf("instance %q of %s: %w", id, kindID, err)
	}
	if slices.Contains(e.announced, unit) {
		return unit, nil
	}
	if !e.requested(kind, unit) {
		return "", sdk.ErrNotRequested
	}
	e.units[unit] = kind
	e.announced = append(e.announced, unit)
	return unit, nil
}

func (e *emitter) fanoutKind(id string) (sdk.UnitKind, bool) {
	for _, kind := range e.meta.Units {
		if kind.ID == id && kind.Fanout {
			return kind, true
		}
	}
	return sdk.UnitKind{}, false
}

func (e *emitter) requested(kind sdk.UnitKind, unit record.Unit) bool {
	_, wholeKind := e.units[kind.Instance()]
	_, instance := e.units[unit]
	return wholeKind || instance
}

// Warn implements sdk.Emitter.
func (e *emitter) Warn(warning record.Warning) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.warn(warning)
}

func (e *emitter) warn(warning record.Warning) error {
	warning.Type = record.TypeWarning
	warning, _ = record.Bounded(warning).(record.Warning)
	if err := e.write(warning); err != nil {
		return err
	}
	e.warnings += warning.Count
	return nil
}

// finishState is how the connector's run ended. signInFailed says that the
// connector stopped because the scanner could not sign in to the source.
type finishState struct {
	failed       bool
	signInFailed bool
	cancelled    bool
	finishedAt   time.Time
}

// failure is the warning for a connector that stopped with an error. It never
// contains the error's text, because the text can quote the source or its
// identity provider. The text goes only to the scan log.
func (s finishState) failure() record.Warning {
	if s.signInFailed {
		return record.Warning{
			Code:    fetch.ReasonSignInFailed,
			Message: "the scanner could not sign in to the source; see the scan log",
			Count:   1,
		}
	}
	return record.Warning{
		Code:    reasonConnectorError,
		Message: "the connector stopped with an error; see the scan log",
		Count:   1,
	}
}

// finish asserts coverage for every unit that the connector did not assert,
// writes the trailer and returns the outcome.
func (e *emitter) finish(scope []record.Unit, state finishState) (record.Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if state.failed {
		if err := e.warn(state.failure()); err != nil {
			return record.OutcomeFailed, err
		}
	}
	for _, unit := range append(slices.Clone(scope), e.announced...) {
		if e.asserted[unit] || strings.HasSuffix(string(unit), "/*") {
			continue
		}
		if err := e.assert(unasserted(unit, state)); err != nil {
			return record.OutcomeFailed, err
		}
	}
	required := func(unit record.Unit) bool { return e.units[unit].Required }
	trailer := record.Trailer{
		Type:       record.TypeTrailer,
		Records:    e.counts,
		Coverage:   e.assertions,
		Warnings:   e.warnings,
		FinishedAt: state.finishedAt,
		Outcome:    record.DeriveOutcome(e.assertions, required, e.warnings, state.cancelled),
	}
	if err := e.write(trailer); err != nil {
		return record.OutcomeFailed, err
	}
	return trailer.Outcome, nil
}

// unasserted is the assertion the runtime makes for a unit that the connector
// said nothing about. It is never complete.
func unasserted(unit record.Unit, state finishState) record.Assertion {
	switch {
	case state.cancelled:
		return record.Assertion{Unit: unit, Status: record.StatusSkipped, Reason: reasonCancelled}
	case state.signInFailed:
		return record.Assertion{
			Unit: unit, Status: record.StatusFailed, Reason: fetch.ReasonSignInFailed,
		}
	case state.failed:
		return record.Assertion{Unit: unit, Status: record.StatusFailed, Reason: reasonConnectorError}
	default:
		return record.Assertion{Unit: unit, Status: record.StatusFailed, Reason: reasonNoAssertion}
	}
}
