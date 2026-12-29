// Package findings checks a source's stored records after each run and records
// what it finds. Every check has a fixed severity, and there are no risk
// scores.
//
// There is one finding for each check and object, kept across runs. It is
// resolved only if:
//
//   - the unit that holds its object was complete and the check no longer
//     matched
//   - the object became absent
//
// An identity's checks use its grants and usage from every source, because one
// source often lists an identity and another grants it access.
package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// The named checks.
const (
	CredentialExpired  = "credential_expired"  //nolint:gosec // G101: a check name, not a credential.
	CredentialExpiring = "credential_expiring" //nolint:gosec // G101: a check name, not a credential.
	SecretNoExpiry     = "secret_no_expiry"    //nolint:gosec // G101: a check name, not a credential.
	Stale              = "stale"
	PrivilegedStale    = "privileged_stale"
	NoOwner            = "no_owner"
	OwnerGone          = "owner_gone"
	OwnerDisabled      = "owner_disabled"
	KeyNotRotated      = "key_not_rotated"
	SASNoExpiryPolicy  = "sas_no_expiry_policy"
	ExternalPrivileged = "external_privileged"
	KeyTooSmall        = "key_too_small"
	WeakSignature      = "weak_signature_algorithm"
	NotAutoRenewed     = "certificate_not_auto_renewed"
	KeyExportable      = "key_exportable"
)

// Severities of findings.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Severity is each check's fixed severity.
var Severity = map[string]string{
	CredentialExpired: High, CredentialExpiring: Medium, SecretNoExpiry: Medium,
	Stale: Medium, PrivilegedStale: High, NoOwner: Medium, OwnerGone: High,
	OwnerDisabled: High, KeyNotRotated: Medium, SASNoExpiryPolicy: Medium,
	ExternalPrivileged: High, KeyTooSmall: High, WeakSignature: High, NotAutoRenewed: Low,
	KeyExportable: Low,
}

// Time limits used by the checks.
const (
	day            = 24 * time.Hour
	ExpiringWindow = 30 * day
	StalePeriod    = 90 * day
	RotationPeriod = 90 * day
)

// Run describes the run whose source is being evaluated.
type Run struct {
	Workspace uuid.UUID
	Source    uuid.UUID
	ID        uuid.UUID
	// Meta describes the source's connector, including which units record
	// owners.
	Meta sdk.Metadata
	// Keys limits the evaluation to these identities. If nil, the whole source
	// is evaluated.
	Keys []string
}

// Result counts what an evaluation changed.
type Result struct {
	Matched  int
	Resolved int64
}

// Evaluate runs every check on the source's records, stores the matches and
// resolves findings that no longer match. q must be in a transaction for the
// run's workspace.
func Evaluate(ctx context.Context, q *db.Queries, run Run) (Result, error) {
	// Only one evaluation runs at a time in a workspace, because it reads
	// owners and evidence that other sources share.
	if err := q.LockFindings(ctx); err != nil {
		return Result{}, fmt.Errorf("lock the workspace's findings: %w", err)
	}
	s, err := load(ctx, q, run)
	if err != nil {
		return Result{}, err
	}
	evaluation := uuid.New()
	matches := s.credentialFindings()
	matches = append(matches, s.identityFindings()...)
	if len(matches) > 0 {
		data, err := json.Marshal(matches)
		if err != nil {
			return Result{}, fmt.Errorf("encode findings: %w", err)
		}
		err = q.UpsertFindings(ctx, db.UpsertFindingsParams{
			WorkspaceID: run.Workspace, SourceID: run.Source, RunID: run.ID,
			Evaluation: evaluation, Findings: data,
		})
		if err != nil {
			return Result{}, fmt.Errorf("store findings: %w", err)
		}
	}
	resolved, err := resolve(ctx, q, run, s, evaluation)
	if err != nil {
		return Result{}, err
	}
	if err := deriveViews(ctx, q, run); err != nil {
		return Result{}, err
	}
	return Result{Matched: len(matches), Resolved: resolved}, nil
}

// resolve removes this source's evidence that was not renewed, and resolves
// findings that no source reports any more. If this source no longer reports a
// finding that other sources still report, the finding stays open under one of
// them.
func resolve(
	ctx context.Context, q *db.Queries, run Run, s *state, evaluation uuid.UUID,
) (int64, error) {
	outcome, err := q.ResolveFindings(ctx, db.ResolveFindingsParams{
		SourceID: run.Source, Evaluation: evaluation, Objects: s.evaluatedObjects(run.Keys),
		Absent: s.absentObjects(), CompleteUnits: s.completeUnits(),
	})
	if err != nil {
		return 0, fmt.Errorf("resolve findings: %w", err)
	}
	// A finding moves only if this source just stopped reporting it.
	if !outcome.LeftUnresolved {
		return outcome.Resolved, nil
	}
	if err := q.RepointFindings(ctx, run.Source); err != nil {
		return 0, fmt.Errorf("point findings at the sources that still report them: %w", err)
	}
	return outcome.Resolved, nil
}

// deriveViews updates the data behind the identity list, the people view and
// the Overview.
func deriveViews(ctx context.Context, q *db.Queries, run Run) error {
	if err := q.RefreshIdentityAttention(ctx, db.RefreshIdentityAttentionParams{
		SourceID: run.Source, RunID: run.ID, Keys: run.Keys,
	}); err != nil {
		return fmt.Errorf("derive the identities' issues and owners: %w", err)
	}
	// The database statistics are only refreshed after a whole source. A few
	// identities do not change them much.
	if run.Keys == nil {
		if err := q.AnalyzeIdentityAttention(ctx); err != nil {
			return fmt.Errorf("update the statistics on the identities' issues: %w", err)
		}
	}
	return recordDailyCounts(ctx, q, run)
}

// recordDailyCounts saves today's counts. The first time, it also rebuilds
// earlier days from history.
func recordDailyCounts(ctx context.Context, q *db.Queries, run Run) error {
	if err := q.UpsertDailyCounts(ctx, run.Source); err != nil {
		return fmt.Errorf("record today's counts for %s: %w", run.Source, err)
	}
	filled, err := q.HasEarlierDailyCounts(ctx, run.Source)
	if err != nil {
		return fmt.Errorf("check the earlier daily counts of %s: %w", run.Source, err)
	}
	if filled {
		return nil
	}
	err = q.BackfillDailyCounts(ctx, db.BackfillDailyCountsParams{
		WorkspaceID: run.Workspace, SourceID: run.Source,
	})
	if err != nil {
		return fmt.Errorf("rebuild the earlier daily counts of %s: %w", run.Source, err)
	}
	return nil
}

// finding is one match of a check on one object.
type finding struct {
	CheckID  string         `json:"check_id"`
	Severity string         `json:"severity"`
	ObjectID uuid.UUID      `json:"object_id"`
	Unit     string         `json:"unit"`
	Records  []recordRef    `json:"records"`
	Detail   map[string]any `json:"detail"`
}

type recordRef struct {
	RecordType string `json:"record_type"`
	Key        string `json:"key"`
}

func refOf(r db.FindingRecordsRow) recordRef {
	return recordRef{RecordType: r.RecordType, Key: r.Key}
}

func newFinding(check string, subject db.FindingRecordsRow, detail map[string]any,
	triggers ...db.FindingRecordsRow,
) finding {
	refs := []recordRef{refOf(subject)}
	for _, trigger := range triggers {
		refs = append(refs, refOf(trigger))
	}
	if detail == nil {
		detail = map[string]any{}
	}
	return finding{
		CheckID: check, Severity: Severity[check], ObjectID: subject.ObjectID,
		Unit: subject.Unit, Records: refs, Detail: detail,
	}
}

// reference is the time that a unit's checks measure from, and whether this run
// completed the unit.
type reference struct {
	at          time.Time
	completeNow bool
}

// Two sources can have units with the same name.
type unitOf struct {
	source uuid.UUID
	unit   string
}

func unitOfRecord(r db.FindingRecordsRow) unitOf {
	return unitOf{source: r.SourceID, unit: r.Unit}
}

// state holds the records that the checks read.
type state struct {
	meta        sdk.Metadata
	refs        map[unitOf]reference
	identities  []db.FindingRecordsRow
	credentials []db.FindingRecordsRow
	// usage is by subject key, owners by the owned key, and grants by grantee
	// key. grants holds only privileged grants that are present.
	usage       map[string][]db.FindingRecordsRow
	owners      map[string][]db.FindingRecordsRow
	grants      map[string][]db.FindingRecordsRow
	manual      map[uuid.UUID][]string
	ownerStates map[string]string
	// objects says whether each object is still present in the source. objectOf
	// maps a record key to its object.
	objects  map[uuid.UUID]bool
	objectOf map[string]uuid.UUID
}

func load(ctx context.Context, q *db.Queries, run Run) (*state, error) {
	s := &state{
		meta: run.Meta, refs: map[unitOf]reference{}, usage: map[string][]db.FindingRecordsRow{},
		owners: map[string][]db.FindingRecordsRow{}, grants: map[string][]db.FindingRecordsRow{},
		manual: map[uuid.UUID][]string{}, ownerStates: map[string]string{},
		objects: map[uuid.UUID]bool{}, objectOf: map[string]uuid.UUID{},
	}
	// When only some identities are evaluated, another source's run caused it.
	// So use the latest run of this source to decide whether a unit is
	// complete.
	refs, err := q.UnitReferenceTimes(ctx, db.UnitReferenceTimesParams{
		SourceID: run.Source, RunID: run.ID, Latest: run.Keys != nil,
	})
	if err != nil {
		return nil, fmt.Errorf("read unit reference times: %w", err)
	}
	for _, ref := range refs {
		s.refs[unitOf{source: run.Source, unit: ref.Unit}] = reference{
			at: ref.Reference, completeNow: ref.CompleteNow,
		}
	}
	records, err := q.FindingRecords(ctx, db.FindingRecordsParams{
		SourceID: run.Source, Keys: run.Keys,
	})
	if err != nil {
		return nil, fmt.Errorf("read the source's records: %w", err)
	}
	for _, r := range records {
		s.add(r)
	}
	if err := s.loadRelated(ctx, q, run.Source); err != nil {
		return nil, err
	}
	return s, s.loadOwners(ctx, q)
}

// loadRelated reads grants and usage that other sources record for these
// identities. As for the source's own records, only units that have been
// complete count.
func (s *state) loadRelated(ctx context.Context, q *db.Queries, source uuid.UUID) error {
	if len(s.identities) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.identities))
	for _, identity := range s.identities {
		keys = append(keys, identity.Key)
	}
	related, err := q.RelatedFindingRecords(ctx, db.RelatedFindingRecordsParams{
		SourceID: source, Keys: keys,
	})
	if err != nil {
		return fmt.Errorf("read other sources' grants and usage of the source's identities: %w",
			err)
	}
	for _, r := range related {
		row := db.FindingRecordsRow{
			SourceID: r.SourceID, RecordType: r.RecordType, Key: r.Key, Unit: r.Unit,
			Kind: r.Kind, Presence: "present", FromKey: r.FromKey, LastUsedAt: r.LastUsedAt,
			UsageWindow: r.UsageWindow, Privileged: r.RecordType == string(record.TypeRelationship),
		}
		s.refs[unitOfRecord(row)] = reference{at: r.Reference}
		s.file(row, true)
	}
	return nil
}

func (s *state) add(r db.FindingRecordsRow) {
	present := r.Presence == "present"
	s.objects[r.ObjectID] = s.objects[r.ObjectID] || present
	s.objectOf[r.Key] = r.ObjectID
	s.file(r, present)
}

func (s *state) file(r db.FindingRecordsRow, present bool) {
	if r.RecordType == string(record.TypeRelationship) {
		s.addRelationship(r, present)
		return
	}
	if !present {
		return
	}
	switch record.Type(r.RecordType) {
	case record.TypeIdentity:
		s.identities = append(s.identities, r)
	case record.TypeCredential, record.TypeSecretEntry:
		s.credentials = append(s.credentials, r)
	case record.TypeUsage:
		s.usage[r.Key] = append(s.usage[r.Key], r)
	case record.TypeRelationship, record.TypeHeader, record.TypeCoverage, record.TypeWarning,
		record.TypeTrailer:
	}
}

// Owners are kept even if absent. Grants are kept only if present and
// privileged.
func (s *state) addRelationship(r db.FindingRecordsRow, present bool) {
	switch {
	case r.Kind == string(record.RelOwnedBy):
		s.owners[r.FromKey.String] = append(s.owners[r.FromKey.String], r)
	case present && r.Kind == string(record.RelHasPermission) && r.Privileged:
		s.grants[r.FromKey.String] = append(s.grants[r.FromKey.String], r)
	}
}

func (s *state) loadOwners(ctx context.Context, q *db.Queries) error {
	manual, err := q.ListManualOwners(ctx)
	if err != nil {
		return fmt.Errorf("read manual owners: %w", err)
	}
	var keys []string
	for _, owner := range manual {
		s.manual[owner.ObjectID] = append(s.manual[owner.ObjectID], owner.OwnerKey)
		keys = append(keys, owner.OwnerKey)
	}
	if len(keys) == 0 {
		return nil
	}
	states, err := q.OwnerAccountStates(ctx, keys)
	if err != nil {
		return fmt.Errorf("read owners' account states: %w", err)
	}
	for _, state := range states {
		s.ownerStates[state.OwnerKey] = state.AccountState
	}
	return nil
}

// absentObjects are objects that the source no longer lists.
func (s *state) absentObjects() []uuid.UUID {
	absent := []uuid.UUID{}
	for object, present := range s.objects {
		if !present {
			absent = append(absent, object)
		}
	}
	return absent
}

func (s *state) completeUnits() []string {
	units := []string{}
	for unit, ref := range s.refs {
		if ref.completeNow {
			units = append(units, unit.unit)
		}
	}
	return units
}

// evaluatedObjects returns nil if the whole source was evaluated.
func (s *state) evaluatedObjects(keys []string) []uuid.UUID {
	if keys == nil {
		return nil
	}
	objects := []uuid.UUID{}
	for _, key := range keys {
		if object, ok := s.objectOf[key]; ok {
			objects = append(objects, object)
		}
	}
	return objects
}
