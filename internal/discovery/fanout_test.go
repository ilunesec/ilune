package discovery_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const unitSubscriptions record.Unit = "subscriptions/tenant"

// fanoutConnector has a static unit, a discovery unit and a required fan-out
// kind whose instances are subscriptions.
func fanoutConnector(discover discoverFunc) fakeConnector {
	meta := fakeMetadata()
	meta.Units = append(meta.Units,
		sdk.UnitKind{
			ID: "subscriptions", SubScope: "tenant",
			Produces: []record.Type{record.TypeIdentity},
		},
		sdk.UnitKind{
			ID: "secrets", SubScope: "subscription", Fanout: true, DiscoveredBy: "subscriptions",
			Required: true, Produces: []record.Type{record.TypeSecretEntry},
		},
	)
	return fakeConnector{meta: meta, discover: discover}
}

func entry(unit record.Unit, key string) record.SecretEntry {
	return record.SecretEntry{
		Class: record.ClassSecret,
		Key:   key, Unit: unit, Kind: "fake.secret", DisplayName: "db",
		Store:  record.Ref{Key: "fake:store", RefKind: record.RefResource},
		Expiry: record.ExpiryNone, State: record.CredentialActive,
	}
}

func coverageOf(t *testing.T, res result) map[record.Unit]record.Assertion {
	t.Helper()
	got := map[record.Unit]record.Assertion{}
	for _, a := range res.trailer(t).Coverage {
		got[a.Unit] = a
	}
	return got
}

func TestFanoutInstancesAreAsserted(t *testing.T) {
	discover := func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		a, err := emit.Instance("secrets", "A")
		if err != nil {
			return err
		}
		if _, err := emit.Instance("secrets", "B"); err != nil {
			return err
		}
		if err := emit.SecretEntry(entry(a, "fake:entry-1")); err != nil {
			return err
		}
		for _, unit := range []record.Unit{unitApps, unitActivity, unitSubscriptions, a} {
			complete := record.Assertion{Unit: unit, Status: record.StatusComplete}
			if err := emit.Coverage(complete); err != nil {
				return err
			}
		}
		return nil
	}
	res := run(t, nil, func(s *discovery.Scan) { s.Connector = fanoutConnector(discover) })
	if res.err != nil {
		t.Fatalf("Run: %v", res.err)
	}
	header := res.lines[0].(record.Header)
	for _, want := range []record.Unit{"secrets/*", unitSubscriptions} {
		if !slices.Contains(header.Scope, want) {
			t.Errorf("header scope = %v, want it to include %s", header.Scope, want)
		}
	}
	coverage := coverageOf(t, res)
	if coverage["secrets/a"].Status != record.StatusComplete {
		t.Errorf("secrets/a = %+v, want complete", coverage["secrets/a"])
	}
	if b := coverage["secrets/b"]; b.Status != record.StatusFailed || b.Reason != "no_assertion" {
		t.Errorf("secrets/b = %+v, want failed with no_assertion", b)
	}
	if res.outcome != record.OutcomePartial {
		t.Errorf("outcome = %q, want partial: a required instance is incomplete", res.outcome)
	}
}

func TestRecordsNeedAnAnnouncedInstance(t *testing.T) {
	var emitErr error
	discover := func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		emitErr = emit.SecretEntry(entry("secrets/c", "fake:entry-1"))
		return emit.Coverage(record.Assertion{Unit: unitApps, Status: record.StatusComplete})
	}
	run(t, nil, func(s *discovery.Scan) { s.Connector = fanoutConnector(discover) })
	if emitErr == nil {
		t.Error("an entry in an unannounced instance was accepted")
	}
}

func TestAnExplicitInstanceLimitsTheScope(t *testing.T) {
	var gotB, gotA error
	discover := func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		_, gotA = emit.Instance("secrets", "A")
		_, gotB = emit.Instance("secrets", "b")
		return gotA
	}
	res := run(t, nil, func(s *discovery.Scan) {
		s.Connector = fanoutConnector(discover)
		s.Scope = []record.Unit{"secrets/a"}
	})
	if res.err != nil {
		t.Fatalf("Run: %v", res.err)
	}
	if gotA != nil || !errors.Is(gotB, sdk.ErrNotRequested) {
		t.Errorf("Instance(A) = %v, Instance(b) = %v; want nil and ErrNotRequested", gotA, gotB)
	}
	header := res.lines[0].(record.Header)
	if !slices.Equal(header.Scope, []record.Unit{"secrets/a", unitSubscriptions}) {
		t.Errorf("header scope = %v, want the instance and its discovery unit", header.Scope)
	}
}

// A requested fan-out instance must be a valid unit. A malformed one is refused
// as an invalid request that names it, before anything is scanned.
func TestMalformedFanoutInstanceIsRefused(t *testing.T) {
	for _, unit := range []record.Unit{"secrets/", "secrets/a/b", "secrets/ABC"} {
		t.Run(string(unit), func(t *testing.T) {
			scan := discovery.Scan{
				Connector: fanoutConnector(func(context.Context, sdk.Request, sdk.Emitter) error {
					return nil
				}),
				Config: map[string]string{"tenant_id": "1111"}, Scope: []record.Unit{unit},
			}
			err := discovery.Validate(scan)
			if !errors.Is(err, discovery.ErrInvalidRequest) || !strings.Contains(err.Error(), string(unit)) {
				t.Errorf("Validate = %v, want ErrInvalidRequest naming %s", err, unit)
			}
		})
	}
}
