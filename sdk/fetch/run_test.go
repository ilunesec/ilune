package fetch_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// coverageEmitter records assertions and refuses identities when told to.
type coverageEmitter struct {
	assertions []record.Assertion
	refuse     error
}

func (e *coverageEmitter) Identity(record.Identity) error         { return e.refuse }
func (e *coverageEmitter) Credential(record.Credential) error     { return nil }
func (e *coverageEmitter) SecretEntry(record.SecretEntry) error   { return nil }
func (e *coverageEmitter) Relationship(record.Relationship) error { return nil }
func (e *coverageEmitter) Usage(record.Usage) error               { return nil }
func (e *coverageEmitter) Warn(record.Warning) error              { return nil }

func (e *coverageEmitter) Instance(string, string) (record.Unit, error) {
	return "", sdk.ErrNotRequested
}

func (e *coverageEmitter) Coverage(a record.Assertion) error {
	e.assertions = append(e.assertions, a)
	return nil
}

const runUnit record.Unit = "items/cluster"

func TestRunAssertsEachUnit(t *testing.T) {
	forbidden := &fetch.StatusError{Status: http.StatusForbidden, Path: "p"}
	tests := []struct {
		name      string
		enumerate func(*fetch.Run) error
		want      record.Status
	}{
		{"success", func(*fetch.Run) error { return nil }, record.StatusComplete},
		{
			"refused after progress",
			func(r *fetch.Run) error { r.Progress(); return forbidden },
			record.StatusPartial,
		},
		{
			"refused after a record",
			func(r *fetch.Run) error {
				if err := r.Track(r.Emit.Identity(record.Identity{})); err != nil {
					return err
				}
				return forbidden
			},
			record.StatusPartial,
		},
		{"refused at once", func(*fetch.Run) error { return forbidden }, record.StatusSkipped},
		{"limited", func(r *fetch.Run) error { r.Limit(); return nil }, record.StatusPartial},
		{
			"refused after a limit",
			func(r *fetch.Run) error { r.Limit(); return forbidden },
			record.StatusPartial,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emit := &coverageEmitter{}
			run := &fetch.Run{Ctx: context.Background(), Emit: emit}
			if err := run.Unit(runUnit, func() error { return tt.enumerate(run) }); err != nil {
				t.Fatalf("Unit: %v", err)
			}
			if len(emit.assertions) != 1 || emit.assertions[0].Status != tt.want {
				t.Errorf("assertions = %+v, want one %s", emit.assertions, tt.want)
			}
		})
	}
}

func TestRunStopsWhenTheEmitterRefuses(t *testing.T) {
	refused := errors.New("line rejected")
	emit := &coverageEmitter{refuse: refused}
	run := &fetch.Run{Ctx: context.Background(), Emit: emit}
	err := run.Unit(runUnit, func() error {
		err := run.Track(emit.Identity(record.Identity{}))
		if !run.Fatal(err) {
			t.Error("Fatal = false for an emitter error")
		}
		return err
	})
	if !errors.Is(err, refused) || len(emit.assertions) != 0 {
		t.Errorf("Unit error = %v, assertions = %v; want the emitter error and no assertion",
			err, emit.assertions)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	emit := &coverageEmitter{}
	run := &fetch.Run{Ctx: ctx, Emit: emit}
	err := run.Unit(runUnit, func() error { cancel(); return errors.New("cut short") })
	if !errors.Is(err, context.Canceled) || len(emit.assertions) != 0 {
		t.Errorf("Unit error = %v, assertions = %v; want cancellation and no assertion",
			err, emit.assertions)
	}
}

func TestWarningsAreNotProgress(t *testing.T) {
	emit := &coverageEmitter{}
	run := fetch.Run{Ctx: context.Background(), Emit: emit}
	err := run.Unit("vaults/sub", func() error {
		if err := run.Warn(record.Warning{Code: "vault_unreadable", Message: "x", Count: 1}); err != nil {
			return err
		}
		return &fetch.StatusError{Status: http.StatusForbidden, Path: "vault/secrets"}
	})
	if err != nil {
		t.Fatalf("Unit: %v", err)
	}
	if got := emit.assertions[0].Status; got != record.StatusSkipped {
		t.Errorf("status = %q, want skipped: nothing was read", got)
	}
}

// The connector's Cause is read first. The shared mapping handles the errors
// that it does not recognise.
func TestRunConnectorCause(t *testing.T) {
	notFound := &fetch.StatusError{Status: http.StatusNotFound, Path: "p"}
	forbidden := &fetch.StatusError{Status: http.StatusForbidden, Path: "p"}
	notAvailable := func(err error) fetch.Cause {
		if fetch.HasStatus(err, http.StatusNotFound) {
			return fetch.Cause{Reason: fetch.ReasonNotAvailable, Skip: true}
		}
		return fetch.Cause{}
	}
	notSkipped := func(error) fetch.Cause { return fetch.Cause{Reason: "source_specific"} }
	tests := []struct {
		name     string
		cause    func(error) fetch.Cause
		progress bool
		err      error
		want     record.Assertion
	}{
		{
			"connector cause wins", notAvailable, false, notFound,
			record.Assertion{Status: record.StatusSkipped, Reason: fetch.ReasonNotAvailable},
		},
		{
			"connector cause after progress", notAvailable, true, notFound,
			record.Assertion{Status: record.StatusPartial, Reason: fetch.ReasonNotAvailable},
		},
		{
			"connector cause not skipped", notSkipped, false, notFound,
			record.Assertion{Status: record.StatusFailed, Reason: "source_specific"},
		},
		{
			"unrecognised falls back", notAvailable, false, forbidden,
			record.Assertion{Status: record.StatusSkipped, Reason: fetch.ReasonPermissionMissing},
		},
		{
			"no cause set", nil, false, notFound,
			record.Assertion{Status: record.StatusFailed, Reason: fetch.ReasonProviderError},
		},
		{
			"success ignores the cause", notSkipped, false, nil,
			record.Assertion{Status: record.StatusComplete},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emit := &coverageEmitter{}
			run := &fetch.Run{Ctx: context.Background(), Emit: emit, Cause: tt.cause}
			err := run.Unit(runUnit, func() error {
				if tt.progress {
					run.Progress()
				}
				return tt.err
			})
			if err != nil {
				t.Fatalf("Unit: %v", err)
			}
			tt.want.Unit = runUnit
			if len(emit.assertions) != 1 || emit.assertions[0] != tt.want {
				t.Errorf("assertions = %+v, want %+v", emit.assertions, tt.want)
			}
		})
	}
}
