package fetch

import (
	"context"
	"errors"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// Run reads a connector's units one at a time and asserts the coverage of each.
// A provider error affects only its own unit. An emitter error ends the scan.
type Run struct {
	Ctx  context.Context
	Emit sdk.Emitter
	// Cause is optional. It reads a failed unit's error before the shared
	// mapping (Reason) does, for a source whose errors say more than their HTTP
	// status. It returns an empty Cause for an error it does not know, and the
	// shared mapping then applies.
	Cause func(error) Cause

	// progress counts what the current unit has read, to tell a partial unit
	// from one that failed before reading anything.
	progress int
	// limited is true if the current unit left something out (see Limit).
	limited bool
}

// emitError marks an error from the emitter, which ends the scan.
type emitError struct{ err error }

func (e *emitError) Error() string { return e.err.Error() }
func (e *emitError) Unwrap() error { return e.err }

// Unit reads one unit and asserts its coverage. It uses Cause if that
// recognises the error, and Assertion otherwise. If nothing failed but Limit
// was called, the unit is partial. Unit returns an error only if the scan must
// stop, because the emitter refused a line or the context ended.
func (r *Run) Unit(unit record.Unit, enumerate func() error) error {
	r.progress, r.limited = 0, false
	err := enumerate()
	var fatal *emitError
	if errors.As(err, &fatal) {
		return fatal.err
	}
	if r.Ctx.Err() != nil {
		return r.Ctx.Err()
	}
	if err == nil && r.limited {
		return r.Emit.Coverage(record.Assertion{
			Unit: unit, Status: record.StatusPartial, Reason: ReasonLimitExceeded,
		})
	}
	return r.Emit.Coverage(r.assertion(unit, err))
}

// Cause is a connector's own reading of the error that ended a unit.
type Cause struct {
	// Reason is the coverage reason code. It is empty if the error was not
	// recognised.
	Reason string
	// Skip marks a unit that read nothing as skipped rather than failed. Use it
	// if there is nothing there that Ilune could read, as with a missing
	// permission.
	Skip bool
	// Cause says why the source could not be reached. Set it only with
	// ReasonUnreachable. Leave it empty if that is not known.
	Cause record.Cause
}

// assertion works like Assertion, but reads the connector's own Cause first.
func (r *Run) assertion(unit record.Unit, err error) record.Assertion {
	if err != nil && r.Cause != nil {
		if cause := r.Cause(err); cause.Reason != "" {
			return causeAssertion(unit, cause, r.progress)
		}
	}
	return Assertion(unit, err, r.progress)
}

// Limit records that the current unit left something out, because one item was
// too big for Ilune to record in full. The unit then ends partial. What was left
// out still counts as read.
func (r *Run) Limit() {
	r.limited = true
	r.progress++
}

// Track records the result of emitting one line. A success counts as progress.
// An error makes Unit end the scan.
func (r *Run) Track(err error) error {
	if err != nil {
		return &emitError{err: err}
	}
	r.progress++
	return nil
}

// Warn emits a warning about something that did not stop the unit. A warning
// is not progress. An emitter error ends the scan, as with Track.
func (r *Run) Warn(warning record.Warning) error {
	if err := r.Emit.Warn(warning); err != nil {
		return &emitError{err: err}
	}
	return nil
}

// Progress counts something read that produced no line, such as a store with no
// entries. A later failure then makes the unit partial, not failed.
func (r *Run) Progress() {
	r.progress++
}

// Fatal reports whether err must end the scan rather than the unit.
func (r *Run) Fatal(err error) bool {
	var fatal *emitError
	return errors.As(err, &fatal) || r.Ctx.Err() != nil
}
