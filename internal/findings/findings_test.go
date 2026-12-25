package findings_test

import (
	"bytes"
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

const (
	unitApps     record.Unit = "apps/tenant"
	unitGrants   record.Unit = "grants/tenant"
	unitActivity record.Unit = "activity/tenant"
	unitStorage  record.Unit = "storage/tenant"
	unitRoles    record.Unit = "roles/tenant"
)

var allUnits = []record.Unit{unitApps, unitGrants, unitActivity, unitStorage, unitRoles}

func metadata() sdk.Metadata {
	relationships := []record.Type{record.TypeRelationship}
	return sdk.Metadata{
		ID: "fake", DisplayName: "Fake", Version: "1.0.0", Namespaces: []string{"fake"},
		SignIn: sdk.SignIn{AuthMethods: []string{"test"}}, IdentityKinds: []string{"fake.app"},
		Units: []sdk.UnitKind{
			{
				ID: "apps", SubScope: "tenant",
				Produces: []record.Type{
					record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
					record.TypeRelationship,
				},
				Relationships: []record.Rel{record.RelOwnedBy},
			},
			{
				ID: "grants", SubScope: "tenant", Produces: relationships,
				Relationships: []record.Rel{record.RelHasPermission},
			},
			{ID: "activity", SubScope: "tenant", Produces: []record.Type{record.TypeUsage}},
			{
				ID: "storage", SubScope: "tenant",
				Produces: []record.Type{record.TypeIdentity, record.TypeCredential},
			},
			// roles does not record owners.
			{ID: "roles", SubScope: "tenant", Produces: []record.Type{record.TypeIdentity}},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeRelationship: {"privileged": sdk.AttrBool},
			record.TypeIdentity: {
				"allow_shared_key_access": sdk.AttrBool, "sas_expiration_period": sdk.AttrString,
			},
		},
	}
}

// started is the time of every test scan.
var started = time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

type harness struct {
	t         *testing.T
	store     *store.Store
	workspace uuid.UUID
	service   *ingest.Service
	clock     time.Time
	// connector is the integration of the next scan. connectors are the
	// integrations that Ilune has.
	connector  string
	connectors map[string]bool
	// If units is set, the next scan reads only those.
	units []record.Unit
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	url := os.Getenv("ILUNE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ILUNE_TEST_DATABASE_URL to run the findings tests; CI always sets it")
	}
	ctx := context.Background()
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	workspace, err := s.EnsureWorkspace(ctx, "test-"+uuid.NewString())
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	h := &harness{
		t: t, store: s, workspace: workspace, clock: started,
		connector: "fake", connectors: map[string]bool{"fake": true},
	}
	h.service = &ingest.Service{
		Store: s, Now: func() time.Time { return h.clock },
		Metadata: func(id string) (sdk.Metadata, bool) {
			meta := metadata()
			meta.ID = id
			return meta, h.connectors[id]
		},
	}
	return h
}

// scan uploads one scan, a day after the last. A nil statuses means every unit
// is complete.
func (h *harness) scan(lines []record.Line, statuses map[record.Unit]record.Status) {
	h.t.Helper()
	h.scanAs("tenant", lines, statuses)
}

// Sources other than "tenant" scan a tenant with their own name.
func (h *harness) scanAs(
	source string, lines []record.Line, statuses map[record.Unit]record.Status,
) {
	h.t.Helper()
	units := allUnits
	if h.units != nil {
		units = h.units
	}
	tenant := "t"
	if source != "tenant" {
		tenant = source
	}
	var out bytes.Buffer
	encoder := record.NewEncoder(&out)
	encode := func(line record.Line) {
		if err := encoder.Encode(line); err != nil {
			h.t.Fatalf("encode %s: %v", line.LineType(), err)
		}
	}
	encode(record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: h.connector, Version: "1.0.0"}, Runtime: "test",
		Source: map[string]string{"tenant_id": tenant}, Scope: units, StartedAt: h.clock,
	})
	counts := map[record.Type]int{}
	for _, line := range lines {
		encode(line)
		counts[line.LineType()]++
	}
	var assertions []record.Assertion
	for _, unit := range units {
		assertion := record.Assertion{Unit: unit, Status: record.StatusComplete}
		if status, ok := statuses[unit]; ok && status != record.StatusComplete {
			assertion = record.Assertion{Unit: unit, Status: status, Reason: "test"}
		}
		assertions = append(assertions, assertion)
		encode(record.Coverage{Type: record.TypeCoverage, Assertion: assertion})
	}
	encode(record.Trailer{
		Type: record.TypeTrailer, Records: counts, Coverage: assertions,
		FinishedAt: h.clock.Add(time.Minute), Outcome: record.OutcomeComplete,
	})
	_, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: source, Actor: "test", Stream: &out,
		OverrideDeletionThreshold: true,
	})
	if err != nil {
		h.t.Fatalf("upload: %v", err)
	}
	h.clock = h.clock.Add(24 * time.Hour)
}

func (h *harness) open() []string {
	h.t.Helper()
	var found []string
	for _, row := range h.findings(pgtype.Bool{Bool: true, Valid: true}) {
		found = append(found, row.CheckID+" "+row.ObjectKey)
	}
	slices.Sort(found)
	return found
}

func (h *harness) findings(open pgtype.Bool) []db.ListFindingsRow {
	h.t.Helper()
	var rows []db.ListFindingsRow
	err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
		var err error
		rows, err = q.ListFindings(context.Background(), db.ListFindingsParams{
			Open: open, Before: time.Now().Add(time.Hour), BeforeID: uuid.Max, PageSize: 1000,
		})
		return err
	})
	if err != nil {
		h.t.Fatalf("list findings: %v", err)
	}
	return rows
}

func app(key string, unit record.Unit) record.Identity {
	return record.Identity{
		Type: record.TypeIdentity, Key: key, Unit: unit, Kind: "fake.app",
		Category: record.CategoryWorkload, DisplayName: key, SourceState: record.SourceStateEnabled,
		Origin: record.OriginInternal,
	}
}

func owned(id record.Identity) []record.Line {
	return []record.Line{id, ownedBy(id.Key, "fake:alice", "")}
}

func ownedBy(key, owner string, state record.AccountState) record.Relationship {
	return record.Relationship{
		Type: record.TypeRelationship, Key: key + "/owner/" + owner, Unit: unitApps,
		Rel: record.RelOwnedBy, From: record.Ref{Key: key},
		To: record.Ref{Key: owner, RefKind: record.RefHuman, AccountState: state},
	}
}

func credential(key string, kind record.CredentialKind, expiry string) record.Credential {
	return record.Credential{
		Type: record.TypeCredential, Key: key, Unit: unitApps, Kind: kind,
		Holder: record.Ref{Key: "fake:holder", RefKind: record.RefIdentity}, Expiry: expiry,
		State: record.CredentialActive,
	}
}

func grant(from string, privileged bool) record.Relationship {
	return record.Relationship{
		Type: record.TypeRelationship, Key: from + "/grant", Unit: unitGrants,
		Rel:  record.RelHasPermission,
		From: record.Ref{Key: from}, To: record.Ref{Key: "fake:target", RefKind: record.RefResource},
		Attributes: map[string]any{"privileged": privileged},
	}
}

func usage(key string, lastUsed *time.Time, window string) record.Usage {
	return record.Usage{
		Type: record.TypeUsage, Key: key, Unit: unitActivity, LastUsedAt: lastUsed,
		Basis: "sign_in", Window: window,
	}
}

func at(value string) *time.Time {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return &t
}

// storageAccount returns an account and one of its keys.
func storageAccount(key, created string, attributes map[string]any) []record.Line {
	account := app(key, unitStorage)
	account.SourceState = record.SourceStateUnknown
	account.Attributes = attributes
	return []record.Line{account, record.Credential{
		Type: record.TypeCredential, Key: key + "-key1", Unit: unitStorage,
		Kind: record.CredentialKey, Holder: record.Ref{Key: key, RefKind: record.RefResource},
		CreatedAt: at(created), Expiry: record.ExpiryNone, State: record.CredentialActive,
	}}
}

func withAttributes(identity record.Identity, attributes map[string]any) record.Identity {
	identity.Attributes = attributes
	return identity
}

func lines(groups ...[]record.Line) []record.Line {
	var all []record.Line
	for _, group := range groups {
		all = append(all, group...)
	}
	return all
}

func one(line record.Line) []record.Line { return []record.Line{line} }

func TestEachCheckFiresAndDoesNotFire(t *testing.T) {
	thirdParty := app("fake:vendor", unitApps)
	thirdParty.Origin = record.OriginThirdParty
	created := app("fake:old-quiet", unitApps)
	created.CreatedAt = at("2026-01-01T00:00:00Z")
	recent := app("fake:new-quiet", unitApps)
	recent.CreatedAt = at("2026-09-20T00:00:00Z")
	h := newHarness(t)
	h.scan(lines(
		one(credential("fake:cred-expired", record.CredentialSecret, "2026-09-01T00:00:00Z")),
		one(credential("fake:cred-expiring", record.CredentialSecret, "2026-10-15T00:00:00Z")),
		one(credential("fake:cred-later", record.CredentialSecret, "2026-12-15T00:00:00Z")),
		one(credential("fake:cred-unknown", record.CredentialSecret, record.ExpiryUnknown)),
		one(credential("fake:cred-forever", record.CredentialSecret, record.ExpiryNone)),
		one(credential("fake:cert-forever", record.CredentialCertificate, record.ExpiryNone)),
		owned(app("fake:idle", unitApps)),
		one(usage("fake:idle", at("2026-06-01T00:00:00Z"), "unspecified")),
		owned(app("fake:busy", unitApps)),
		one(usage("fake:busy", at("2026-09-20T00:00:00Z"), "unspecified")),
		owned(app("fake:unmeasured", unitApps)), one(usage("fake:unmeasured", nil, "unspecified")),
		owned(created), one(usage("fake:old-quiet", nil, "token_lifetime")),
		owned(recent), one(usage("fake:new-quiet", nil, "token_lifetime")),
		owned(app("fake:admin-idle", unitApps)),
		one(usage("fake:admin-idle", at("2026-05-01T00:00:00Z"), "unspecified")),
		one(grant("fake:admin-idle", true)),
		owned(thirdParty), one(grant("fake:vendor", true)),
		owned(app("fake:internal-admin", unitApps)), one(grant("fake:internal-admin", true)),
		one(app("fake:orphan", unitApps)),
		one(app("fake:role", unitRoles)),
		[]record.Line{
			app("fake:left", unitApps), ownedBy("fake:left", "fake:bob", record.AccountDisabled),
			app("fake:half", unitApps), ownedBy("fake:half", "fake:bob", record.AccountDisabled),
			ownedBy("fake:half", "fake:carol", record.AccountEnabled),
		},
		storageAccount("fake:account-old", "2026-01-01T00:00:00Z",
			map[string]any{"allow_shared_key_access": true, "sas_expiration_period": "1.00:00:00"}),
		// Without shared keys, it needs no SAS policy.
		one(withAttributes(app("fake:account-off", unitStorage),
			map[string]any{"allow_shared_key_access": false})),
		storageAccount("fake:account-new", "2026-09-01T00:00:00Z",
			map[string]any{"allow_shared_key_access": true}),
		storageAccount("fake:account-sas", "2026-09-01T00:00:00Z",
			map[string]any{"allow_shared_key_access": true, "sas_expiration_period": "1.00:00:00"}),
	), nil)
	want := []string{
		"credential_expired fake:cred-expired",
		"credential_expiring fake:cred-expiring",
		"external_privileged fake:vendor",
		"key_not_rotated fake:account-old-key1",
		"no_owner fake:orphan",
		"owner_disabled fake:left",
		"privileged_stale fake:admin-idle",
		"sas_no_expiry_policy fake:account-new",
		"secret_no_expiry fake:cred-forever",
		"stale fake:admin-idle",
		"stale fake:idle",
		"stale fake:old-quiet",
	}
	if got := h.open(); !slices.Equal(got, want) {
		t.Errorf("open findings:\n%v\nwant\n%v", got, want)
	}
}

// It had an owner before, so this is owner_gone and not no_owner.
func TestOwnerGone(t *testing.T) {
	h := newHarness(t)
	h.scan(owned(app("fake:app", unitApps)), nil)
	h.scan(one(app("fake:app", unitApps)), nil)
	if got := h.open(); !slices.Equal(got, []string{"owner_gone fake:app"}) {
		t.Errorf("open findings = %v, want owner_gone", got)
	}
}

// A finding is resolved only by a run that completed its unit.
func TestFindingLifecycle(t *testing.T) {
	h := newHarness(t)
	orphan := app("fake:orphan", unitApps)
	h.scan(one(orphan), nil)
	first := h.findings(pgtype.Bool{})[0]

	h.scan(owned(orphan), map[record.Unit]record.Status{unitApps: record.StatusPartial})
	if got := h.open(); !slices.Equal(got, []string{"no_owner fake:orphan"}) {
		t.Fatalf("after a partial scan: %v, want the finding still open", got)
	}

	h.scan(owned(orphan), nil)
	rows := h.findings(pgtype.Bool{})
	if len(rows) != 1 || rows[0].ID != first.ID ||
		rows[0].ResolvedReason.String != "no_longer_matches" {
		t.Fatalf("after a complete scan with an owner: %+v, want the same finding resolved", rows)
	}

	h.scan(nil, nil)
	if got := h.open(); len(got) != 0 {
		t.Errorf("after the object went: %v, want nothing open", got)
	}
}

// One source cannot resolve a finding that another still matches.
func TestAFindingIsOpenWhileAnySourceMatches(t *testing.T) {
	h := newHarness(t)
	noExpiry := one(credential("fake:c", record.CredentialSecret, record.ExpiryNone))
	expiring := one(credential("fake:c", record.CredentialSecret, "2027-06-01T00:00:00Z"))
	state := func() string {
		rows := h.findings(pgtype.Bool{})
		if len(rows) != 1 {
			t.Fatalf("findings = %+v, want one", rows)
		}
		if rows[0].ResolvedAt.Valid {
			return "resolved"
		}
		return "open"
	}

	h.scanAs("other", noExpiry, nil)
	h.scan(noExpiry, nil)
	tenant := h.findings(pgtype.Bool{})[0].SourceID
	h.scanAs("other", expiring, nil)
	if got := state(); got != "open" {
		t.Fatalf("after the source that matched first stopped: %s, want open", got)
	}
	h.scanAs("other", noExpiry, nil)
	if got := h.findings(pgtype.Bool{})[0].SourceID; got == tenant {
		t.Fatal("the finding does not name the source that matched it last")
	}
	h.scanAs("other", expiring, nil)
	if got := state(); got != "open" {
		t.Fatalf("after the other source matched and stopped again: %s, want open", got)
	}
	if got := h.findings(pgtype.Bool{})[0].SourceID; got != tenant {
		t.Errorf("the finding names source %s, want the one that still reports it", got)
	}
	h.scan(expiring, nil)
	if got := state(); got != "resolved" {
		t.Fatalf("after the last source stopped: %s, want resolved", got)
	}
	h.scanAs("other", noExpiry, nil)
	if got := state(); got != "open" {
		t.Errorf("after one source matched again: %s, want open", got)
	}
}

func TestEachSourceCountsTheCredentialFindingsItReports(t *testing.T) {
	h := newHarness(t)
	expired := one(credential("fake:c", record.CredentialSecret, "2026-01-01T00:00:00Z"))
	current := one(credential("fake:c", record.CredentialSecret, "2027-06-01T00:00:00Z"))
	counts := func() map[uuid.UUID]int64 {
		var rows []db.OpenCredentialFindingsRow
		err := h.store.InWorkspace(context.Background(), h.workspace, func(q *db.Queries) error {
			var err error
			rows, err = q.OpenCredentialFindings(context.Background())
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		expiredBy := map[uuid.UUID]int64{}
		for _, row := range rows {
			expiredBy[row.SourceID] = row.Expired
		}
		return expiredBy
	}
	h.scan(expired, nil)
	tenant := h.findings(pgtype.Bool{})[0].SourceID
	h.scanAs("other", expired, nil)
	got := counts()
	if len(got) != 2 {
		t.Fatalf("expired by source = %v, want both sources to count it", got)
	}
	for source, n := range got {
		if n != 1 {
			t.Errorf("source %s counts %d expired, want 1", source, n)
		}
	}
	h.scanAs("other", current, nil)
	if got := counts(); len(got) != 1 || got[tenant] != 1 {
		t.Errorf("expired by source = %v, want 1 for %s, the one that still reports it",
			got, tenant)
	}
}

func TestResolvedFindingReopens(t *testing.T) {
	h := newHarness(t)
	h.scan(one(credential("fake:c", record.CredentialSecret, record.ExpiryNone)), nil)
	first := h.findings(pgtype.Bool{})[0]
	h.scan(one(credential("fake:c", record.CredentialSecret, "2027-06-01T00:00:00Z")), nil)
	h.scan(one(credential("fake:c", record.CredentialSecret, record.ExpiryNone)), nil)
	rows := h.findings(pgtype.Bool{})
	if len(rows) != 1 || rows[0].ID != first.ID || rows[0].ResolvedAt.Valid ||
		!rows[0].FirstSeen.Equal(first.FirstSeen) {
		t.Errorf("findings = %+v, want the first finding reopened with its first-seen time", rows)
	}
}

// Without a complete run, there is no reference time.
func TestNoFindingsBeforeAUnitIsComplete(t *testing.T) {
	h := newHarness(t)
	h.scan(one(app("fake:orphan", unitApps)),
		map[record.Unit]record.Status{unitApps: record.StatusPartial})
	if got := h.open(); len(got) != 0 {
		t.Errorf("open findings = %v, want none before apps was ever complete", got)
	}
}
