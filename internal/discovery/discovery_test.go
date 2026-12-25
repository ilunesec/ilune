package discovery_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/discovery"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const (
	unitApps     record.Unit = "apps/tenant"
	unitActivity record.Unit = "activity/tenant"
)

type discoverFunc func(ctx context.Context, req sdk.Request, emit sdk.Emitter) error

type fakeConnector struct {
	meta     sdk.Metadata
	discover discoverFunc
}

func (f fakeConnector) Metadata() sdk.Metadata { return f.meta }

func (f fakeConnector) Check(context.Context, sdk.Request) ([]sdk.Prediction, error) {
	return nil, nil
}

func (f fakeConnector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	return f.discover(ctx, req, emit)
}

func fakeMetadata() sdk.Metadata {
	return sdk.Metadata{
		ID:            "fake",
		DisplayName:   "Fake source",
		Version:       "0.1.0",
		Namespaces:    []string{"fake"},
		SignIn:        sdk.SignIn{AuthMethods: []string{"test"}},
		IdentityKinds: []string{"fake.app"},
		Units: []sdk.UnitKind{
			{
				ID: "apps", SubScope: "tenant", Required: true,
				Produces: []record.Type{
					record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
					record.TypeRelationship,
				},
				Relationships: []record.Rel{record.RelOwnedBy},
			},
			{ID: "activity", SubScope: "tenant", Produces: []record.Type{record.TypeUsage}},
		},
		Config: []sdk.ConfigField{
			{Name: "tenant_id", Help: "the tenant to scan", Required: true},
			{Name: "cloud", Help: "the cloud environment", Default: "public"},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"audience":  sdk.AttrString,
				"verified":  sdk.AttrBool,
				"app_roles": sdk.AttrNumber,
				"reply_to":  sdk.AttrStrings,
				"publisher": sdk.AttrRef,
			},
		},
	}
}

func identity(key string) record.Identity {
	return record.Identity{
		Key:         key,
		Unit:        unitApps,
		Kind:        "fake.app",
		Category:    record.CategoryWorkload,
		DisplayName: "billing-export",
		SourceState: record.SourceStateEnabled,
		Origin:      record.OriginInternal,
	}
}

func usage(key string) record.Usage {
	return record.Usage{Key: key, Unit: unitActivity, Basis: "sign_in", Window: "P30D"}
}

func complete(unit record.Unit) record.Assertion {
	return record.Assertion{Unit: unit, Status: record.StatusComplete}
}

// happyPath emits one record per unit and asserts both units complete.
func happyPath(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
	return errors.Join(
		emit.Identity(identity("fake:1")),
		emit.Coverage(complete(unitApps)),
		emit.Usage(usage("fake:1")),
		emit.Coverage(complete(unitActivity)),
	)
}

type result struct {
	outcome record.Outcome
	err     error
	lines   []record.Line
	raw     string
}

func (r result) trailer(t *testing.T) record.Trailer {
	t.Helper()
	if len(r.lines) == 0 {
		t.Fatal("the stream is empty")
	}
	trailer, ok := r.lines[len(r.lines)-1].(record.Trailer)
	if !ok {
		t.Fatalf("last line is a %s, want the trailer", r.lines[len(r.lines)-1].LineType())
	}
	return trailer
}

func (r result) status(t *testing.T, unit record.Unit) record.Assertion {
	t.Helper()
	for _, assertion := range r.trailer(t).Coverage {
		if assertion.Unit == unit {
			return assertion
		}
	}
	t.Fatalf("the trailer has no assertion for %q", unit)
	return record.Assertion{}
}

func run(t *testing.T, discover discoverFunc, change func(*discovery.Scan)) result {
	t.Helper()
	return runContext(context.Background(), t, discover, change)
}

func runContext(
	ctx context.Context, t *testing.T, discover discoverFunc, change func(*discovery.Scan),
) result {
	t.Helper()
	var out bytes.Buffer
	clock := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	scan := discovery.Scan{
		Connector: fakeConnector{meta: fakeMetadata(), discover: discover},
		Config:    map[string]string{"tenant_id": "1111"},
		Out:       &out,
		Version:   "test",
		Now: func() time.Time {
			clock = clock.Add(time.Minute)
			return clock
		},
	}
	if change != nil {
		change(&scan)
	}
	outcome, err := discovery.Run(ctx, scan)
	res := result{outcome: outcome, err: err, raw: out.String()}
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line, decodeErr := record.Decode(scanner.Bytes())
		if decodeErr != nil {
			t.Fatalf("the runtime wrote an invalid line: %v\n%s", decodeErr, scanner.Text())
		}
		res.lines = append(res.lines, line)
	}
	return res
}

func TestRunWritesACompleteStream(t *testing.T) {
	res := run(t, happyPath, nil)
	if res.err != nil {
		t.Fatalf("Run: %v", res.err)
	}
	if res.outcome != record.OutcomeComplete {
		t.Errorf("outcome = %q, want complete", res.outcome)
	}
	var types []string
	for _, line := range res.lines {
		types = append(types, string(line.LineType()))
	}
	want := "header identity coverage usage coverage trailer"
	if got := strings.Join(types, " "); got != want {
		t.Errorf("stream lines = %q, want %q", got, want)
	}

	header := res.lines[0].(record.Header)
	if header.Connector.ID != "fake" || header.Runtime != "test" {
		t.Errorf("header = %+v, want connector fake and runtime test", header)
	}
	if header.Source["tenant_id"] != "1111" || header.Source["cloud"] != "public" {
		t.Errorf("header source = %v, want the configuration with defaults applied", header.Source)
	}
	if len(header.Scope) != 2 {
		t.Errorf("header scope = %v, want both units", header.Scope)
	}
	headerLine, _, _ := strings.Cut(res.raw, "\n")
	if header.Origin != nil || strings.Contains(headerLine, `"origin"`) {
		t.Errorf("a scan without an origin wrote one: %+v", header.Origin)
	}

	trailer := res.trailer(t)
	if trailer.Outcome != res.outcome {
		t.Errorf("trailer outcome = %q, want %q", trailer.Outcome, res.outcome)
	}
	if trailer.Records[record.TypeIdentity] != 1 || trailer.Records[record.TypeUsage] != 1 {
		t.Errorf("trailer records = %v, want one identity and one usage", trailer.Records)
	}
	if !trailer.FinishedAt.After(header.StartedAt) {
		t.Errorf("finished at %v, want after start %v", trailer.FinishedAt, header.StartedAt)
	}
}

func TestRunWritesTheOriginToTheHeader(t *testing.T) {
	origin := record.ScanOrigin{Hostname: "agent-1", CIJobURL: "https://ci.example/jobs/1"}
	res := run(t, happyPath, func(scan *discovery.Scan) { scan.Origin = &origin })
	header := res.lines[0].(record.Header)
	if header.Origin == nil || *header.Origin != origin {
		t.Errorf("header origin = %+v, want %+v", header.Origin, origin)
	}
}

func TestRunPassesTheResolvedRequestToTheConnector(t *testing.T) {
	var got sdk.Request
	discover := func(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
		got = req
		return happyPath(ctx, req, emit)
	}
	run(t, discover, nil)
	if got.Config["cloud"] != "public" || got.Config["tenant_id"] != "1111" {
		t.Errorf("config = %v, want defaults applied", got.Config)
	}
	if len(got.Scope) != 2 {
		t.Errorf("scope = %v, want both units", got.Scope)
	}
}

func TestRunRefusesInvalidRequests(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*discovery.Scan)
		wantErr string
	}{
		{
			name:    "missing required setting",
			change:  func(s *discovery.Scan) { s.Config = nil },
			wantErr: `"tenant_id" is required (the tenant to scan)`,
		},
		{
			name: "unknown setting",
			change: func(s *discovery.Scan) {
				s.Config = map[string]string{"tenant_id": "1", "tennant": "2"}
			},
			wantErr: `"tennant" is not a setting`,
		},
		{
			name:    "unknown coverage unit",
			change:  func(s *discovery.Scan) { s.Scope = []record.Unit{"mailboxes/tenant"} },
			wantErr: `no coverage unit "mailboxes/tenant"; it has: [activity/tenant apps/tenant]`,
		},
		{
			name: "invalid connector metadata",
			change: func(s *discovery.Scan) {
				meta := fakeMetadata()
				meta.Units = nil
				s.Connector = fakeConnector{meta: meta, discover: happyPath}
			},
			wantErr: "at least one coverage unit kind is required",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			discover := func(context.Context, sdk.Request, sdk.Emitter) error {
				called = true
				return errors.New("the connector must not run for a refused scan")
			}
			res := run(t, discover, func(s *discovery.Scan) {
				tt.change(s)
				if connector, ok := s.Connector.(fakeConnector); ok {
					connector.discover = discover
					s.Connector = connector
				}
				// Validate refuses exactly what Run refuses.
				err := discovery.Validate(*s)
				if !errors.Is(err, discovery.ErrInvalidRequest) ||
					!strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("Validate error = %v, want one containing %q", err, tt.wantErr)
				}
			})
			if !errors.Is(res.err, discovery.ErrInvalidRequest) {
				t.Fatalf("error = %v, want it to wrap ErrInvalidRequest", res.err)
			}
			if !strings.Contains(res.err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", res.err, tt.wantErr)
			}
			if res.raw != "" || called {
				t.Errorf("a refused scan wrote %q and called the connector: %v", res.raw, called)
			}
		})
	}
}

func TestRunRestrictsTheScope(t *testing.T) {
	discover := func(_ context.Context, req sdk.Request, emit sdk.Emitter) error {
		if len(req.Scope) != 1 || req.Scope[0] != unitApps {
			t.Errorf("connector scope = %v, want only %q", req.Scope, unitApps)
		}
		if err := emit.Usage(usage("fake:1")); err == nil {
			t.Error("a record for a unit outside the scope was accepted")
		}
		if err := emit.Coverage(complete(unitActivity)); err == nil {
			t.Error("coverage for a unit outside the scope was accepted")
		}
		return emit.Coverage(complete(unitApps))
	}
	res := run(t, discover, func(s *discovery.Scan) { s.Scope = []record.Unit{unitApps} })
	if res.outcome != record.OutcomeComplete {
		t.Errorf("outcome = %q, want complete", res.outcome)
	}
	if got := res.trailer(t).Coverage; len(got) != 1 {
		t.Errorf("trailer coverage = %v, want only the requested unit", got)
	}
}

func TestEmitterRejectsUndeclaredOutput(t *testing.T) {
	withAttribute := func(name string, value any) record.Identity {
		i := identity("fake:1")
		i.Attributes = map[string]any{name: value}
		return i
	}
	tests := []struct {
		name    string
		emit    func(sdk.Emitter) error
		wantErr string
	}{
		{
			name:    "undeclared attribute",
			emit:    func(e sdk.Emitter) error { return e.Identity(withAttribute("notes", "x")) },
			wantErr: `attribute "notes" is not declared`,
		},
		{
			name:    "attribute of the wrong type",
			emit:    func(e sdk.Emitter) error { return e.Identity(withAttribute("verified", "yes")) },
			wantErr: `attribute "verified" is a string, want bool`,
		},
		{
			name: "reference attribute without a kind",
			emit: func(e sdk.Emitter) error {
				return e.Identity(withAttribute("publisher", record.Ref{Key: "fake:9"}))
			},
			wantErr: `attribute "publisher"`,
		},
		{
			name:    "undeclared key namespace",
			emit:    func(e sdk.Emitter) error { return e.Identity(identity("other:1")) },
			wantErr: `key namespace "other" is not declared`,
		},
		{
			name: "undeclared identity kind",
			emit: func(e sdk.Emitter) error {
				i := identity("fake:1")
				i.Kind = "fake.robot"
				return e.Identity(i)
			},
			wantErr: `kind "fake.robot" is not declared`,
		},
		{
			name: "relationship type the unit does not declare",
			emit: func(e sdk.Emitter) error {
				return e.Relationship(record.Relationship{
					Key: "fake:grant-1", Unit: unitApps, Rel: record.RelHasPermission,
					From: record.Ref{Key: "fake:1"},
					To:   record.Ref{Key: "fake:2", RefKind: record.RefIdentity},
				})
			},
			wantErr: `unit "apps/tenant" does not declare has_permission relationships`,
		},
		{
			name: "record type the unit does not produce",
			emit: func(e sdk.Emitter) error {
				u := usage("fake:1")
				u.Unit = unitApps
				return e.Usage(u)
			},
			wantErr: `unit "apps/tenant" does not declare usage records`,
		},
		{
			name: "record after its unit was asserted",
			emit: func(e sdk.Emitter) error {
				if err := e.Coverage(complete(unitApps)); err != nil {
					return err
				}
				return e.Identity(identity("fake:1"))
			},
			wantErr: "was already asserted",
		},
		{
			name: "second assertion for a unit",
			emit: func(e sdk.Emitter) error {
				if err := e.Coverage(complete(unitApps)); err != nil {
					return err
				}
				return e.Coverage(complete(unitApps))
			},
			wantErr: "was already asserted",
		},
		{
			name: "record that breaks the schema",
			emit: func(e sdk.Emitter) error {
				i := identity("fake:1")
				i.Category = "robot"
				return e.Identity(i)
			},
			wantErr: "category",
		},
		{
			name: "non-complete assertion without a reason",
			emit: func(e sdk.Emitter) error {
				return e.Coverage(record.Assertion{Unit: unitApps, Status: record.StatusPartial})
			},
			wantErr: "reason is required",
		},
		{
			name:    "warning without a count",
			emit:    func(e sdk.Emitter) error { return e.Warn(record.Warning{Code: "x", Message: "y"}) },
			wantErr: "at least 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var emitErr error
			res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
				emitErr = tt.emit(emit)
				return nil
			}, nil)
			if emitErr == nil {
				t.Fatal("the emitter accepted undeclared output")
			}
			if !strings.Contains(emitErr.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", emitErr, tt.wantErr)
			}
			for _, line := range res.lines {
				if line.LineType() == record.TypeIdentity || line.LineType() == record.TypeUsage {
					t.Errorf("a rejected record reached the stream: %+v", line)
				}
			}
		})
	}
}

func TestEmitterAcceptsDeclaredAttributes(t *testing.T) {
	res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		i := identity("fake:1")
		i.Attributes = map[string]any{
			"audience":  "single_tenant",
			"verified":  true,
			"app_roles": 3,
			"reply_to":  []string{"https://example.test"},
			"publisher": record.Ref{Key: "fake:9", RefKind: record.RefIdentity},
		}
		return emit.Identity(i)
	}, nil)
	if res.err != nil {
		t.Fatalf("Run: %v", res.err)
	}
	if got := res.trailer(t).Records[record.TypeIdentity]; got != 1 {
		t.Errorf("identities written = %d, want 1", got)
	}
}

// One very long value from a source must not make a line too large to upload.
func TestEmitterBoundsEverySourceString(t *testing.T) {
	long := strings.Repeat("x", 10_000)
	res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		i := identity("fake:1")
		i.DisplayName = long
		i.Attributes = map[string]any{
			"audience":  long,
			"reply_to":  []string{"short", long},
			"publisher": record.Ref{Key: "fake:9", RefKind: record.RefHuman, Contact: long},
		}
		return errors.Join(
			emit.Identity(i),
			emit.Credential(record.Credential{
				Key: "fake:c1", Unit: unitApps, Kind: record.CredentialSecret,
				Holder: record.Ref{Key: "fake:1", RefKind: record.RefHuman, Contact: long},
				Expiry: record.ExpiryUnknown, State: record.CredentialStateUnknown,
				Identifiers: map[string]string{"key_id": long},
			}),
			emit.SecretEntry(record.SecretEntry{
				Class: record.ClassSecret,
				Key:   "fake:s1", Unit: unitApps, Kind: "fake.secret", DisplayName: long,
				Store:  record.Ref{Key: "fake:store", RefKind: record.RefResource, DisplayName: long},
				Expiry: record.ExpiryNone, State: record.CredentialActive,
			}),
		)
	}, nil)
	if res.err != nil {
		t.Fatalf("Run: %v", res.err)
	}
	var texts []string
	for _, line := range res.lines {
		switch typed := line.(type) {
		case record.Identity:
			// Decoded attributes are plain JSON values, so a reference is a map.
			publisher, _ := typed.Attributes["publisher"].(map[string]any)
			replyTo, _ := typed.Attributes["reply_to"].([]any)
			contact, _ := publisher["contact"].(string)
			texts = append(texts, typed.DisplayName, typed.Attributes["audience"].(string), contact)
			for _, item := range replyTo {
				texts = append(texts, item.(string))
			}
		case record.Credential:
			texts = append(texts, typed.Holder.Contact, typed.Identifiers["key_id"])
		case record.SecretEntry:
			texts = append(texts, typed.DisplayName, typed.Store.DisplayName)
		}
	}
	if len(texts) != 9 {
		t.Fatalf("found %d texts, want 9", len(texts))
	}
	for i, text := range texts {
		if len([]rune(text)) > 4096 {
			t.Errorf("text %d has %d characters, want at most 4096", i, len([]rune(text)))
		}
	}
}

func TestRunNeverInfersCompleteness(t *testing.T) {
	t.Run("connector forgets an assertion", func(t *testing.T) {
		res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
			return emit.Coverage(complete(unitActivity))
		}, nil)
		got := res.status(t, unitApps)
		if got.Status != record.StatusFailed || got.Reason != "no_assertion" {
			t.Errorf("unasserted unit = %+v, want failed with reason no_assertion", got)
		}
		if res.outcome != record.OutcomePartial {
			t.Errorf("outcome = %q, want partial", res.outcome)
		}
	})

	t.Run("connector returns an error", func(t *testing.T) {
		res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
			if err := emit.Coverage(complete(unitApps)); err != nil {
				return err
			}
			return errors.New("graph returned 503 for token abc")
		}, nil)
		if res.err == nil || !strings.Contains(res.err.Error(), `connector "fake"`) {
			t.Errorf("error = %v, want the connector's error", res.err)
		}
		got := res.status(t, unitActivity)
		if got.Status != record.StatusFailed || got.Reason != "connector_error" {
			t.Errorf("unasserted unit = %+v, want failed with reason connector_error", got)
		}
		if res.outcome != record.OutcomeCompleteWithWarnings {
			t.Errorf("outcome = %q, want complete_with_warnings", res.outcome)
		}
		if strings.Contains(res.raw, "abc") {
			t.Errorf("the connector's error text leaked into the stream:\n%s", res.raw)
		}
	})

	t.Run("connector stops because sign-in failed", func(t *testing.T) {
		const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
		res := run(t, func(context.Context, sdk.Request, sdk.Emitter) error {
			refused := errors.New("AADSTS7000215: invalid client secret " + marker)
			return fmt.Errorf("list applications: %w", &fetch.SignInError{Err: refused})
		}, nil)
		if res.err == nil {
			t.Error("error = nil, want the connector's error")
		}
		trailer := res.trailer(t)
		if len(trailer.Coverage) == 0 || res.outcome != record.OutcomeFailed {
			t.Errorf("trailer = %+v, want a failed run with coverage", trailer)
		}
		for _, got := range trailer.Coverage {
			if got.Status != record.StatusFailed || got.Reason != "sign_in_failed" {
				t.Errorf("unit = %+v, want failed with reason sign_in_failed", got)
			}
		}
		if !strings.Contains(res.raw, `"code":"sign_in_failed"`) {
			t.Errorf("no sign_in_failed warning in the stream:\n%s", res.raw)
		}
		if strings.Contains(res.raw, marker) || strings.Contains(res.raw, "AADSTS") {
			t.Errorf("the sign-in error text leaked into the stream:\n%s", res.raw)
		}
	})

	t.Run("nothing asserted", func(t *testing.T) {
		res := run(t, func(context.Context, sdk.Request, sdk.Emitter) error { return nil }, nil)
		if res.outcome != record.OutcomeFailed {
			t.Errorf("outcome = %q, want failed", res.outcome)
		}
	})
}

func TestRunReportsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	res := runContext(ctx, t, func(ctx context.Context, _ sdk.Request, emit sdk.Emitter) error {
		if err := emit.Identity(identity("fake:1")); err != nil {
			return err
		}
		if err := emit.Coverage(complete(unitApps)); err != nil {
			return err
		}
		cancel()
		return ctx.Err()
	}, nil)
	if res.err != nil {
		t.Errorf("error = %v, want none for a cancelled scan", res.err)
	}
	if res.outcome != record.OutcomeCancelled {
		t.Errorf("outcome = %q, want cancelled", res.outcome)
	}
	got := res.status(t, unitActivity)
	if got.Status != record.StatusSkipped || got.Reason != "cancelled" {
		t.Errorf("unasserted unit = %+v, want skipped with reason cancelled", got)
	}
	if res.trailer(t).Records[record.TypeIdentity] != 1 {
		t.Error("records emitted before cancellation were not kept")
	}
}

func TestRunReportsEveryWrittenLineToObserve(t *testing.T) {
	var observed []record.Type
	res := run(t, happyPath, func(s *discovery.Scan) {
		s.Observe = func(line record.Line) { observed = append(observed, line.LineType()) }
	})
	if len(observed) != len(res.lines) {
		t.Fatalf("observed %d lines, the stream has %d", len(observed), len(res.lines))
	}
	for i, line := range res.lines {
		if observed[i] != line.LineType() {
			t.Errorf("line %d: observed %s, wrote %s", i, observed[i], line.LineType())
		}
	}
}

func TestRunCountsWarnings(t *testing.T) {
	res := run(t, func(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
		warning := record.Warning{Code: "throttled", Unit: unitApps, Message: "slow", Count: 3}
		if err := emit.Warn(warning); err != nil {
			return err
		}
		return happyPath(ctx, req, emit)
	}, nil)
	if got := res.trailer(t).Warnings; got != 3 {
		t.Errorf("trailer warnings = %d, want 3", got)
	}
	if res.outcome != record.OutcomeCompleteWithWarnings {
		t.Errorf("outcome = %q, want complete_with_warnings", res.outcome)
	}
}

func TestRunBoundsSourceText(t *testing.T) {
	long := strings.Repeat("é", 5000)
	res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		i := identity("fake:1")
		i.DisplayName = long
		i.Attributes = map[string]any{"audience": long}
		return emit.Identity(i)
	}, nil)
	got := res.lines[1].(record.Identity)
	if n := len([]rune(got.DisplayName)); n != 4096 {
		t.Errorf("display name length = %d characters, want 4096", n)
	}
	if n := len([]rune(got.Attributes["audience"].(string))); n != 4096 {
		t.Errorf("attribute length = %d characters, want 4096", n)
	}
}

type brokenWriter struct {
	writes int
	failAt int
}

func (b *brokenWriter) Write(data []byte) (int, error) {
	b.writes++
	if b.writes >= b.failAt {
		return 0, errors.New("disk full")
	}
	return len(data), nil
}

func TestRunReportsWriteFailures(t *testing.T) {
	for _, failAt := range []int{1, 2, 4} {
		res := run(t, happyPath, func(s *discovery.Scan) { s.Out = &brokenWriter{failAt: failAt} })
		if res.err == nil || !strings.Contains(res.err.Error(), "disk full") {
			t.Errorf("fail at write %d: error = %v, want the write failure", failAt, res.err)
		}
		if res.outcome != record.OutcomeFailed {
			t.Errorf("fail at write %d: outcome = %q, want failed", failAt, res.outcome)
		}
	}
}

func TestEmitterIsSafeForConcurrentUse(t *testing.T) {
	const workers, perWorker = 8, 50
	res := run(t, func(_ context.Context, _ sdk.Request, emit sdk.Emitter) error {
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				for i := range perWorker {
					key := fmt.Sprintf("fake:%d-%d", w, i)
					if err := emit.Identity(identity(key)); err != nil {
						t.Errorf("Identity: %v", err)
					}
				}
			})
		}
		wg.Wait()
		return emit.Coverage(complete(unitApps))
	}, nil)
	if got := res.trailer(t).Records[record.TypeIdentity]; got != workers*perWorker {
		t.Errorf("identities written = %d, want %d", got, workers*perWorker)
	}
}
