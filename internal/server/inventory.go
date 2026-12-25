package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/sdk"
)

const (
	defaultPage     = 100
	maxPage         = 500
	maxRecordsPage  = 1000
	bulkReadRecords = 500
	maxNameLength   = 200
)

func pageSize(limit *int, maximum int) (int, error) {
	if limit == nil {
		return defaultPage, nil
	}
	if *limit < 1 || *limit > maximum {
		return 0, badRequestError{message: fmt.Sprintf("limit must be between 1 and %d", maximum)}
	}
	return *limit, nil
}

// inWorkspace also turns "no rows" into ErrNotFound.
func (h *handlers) inWorkspace(ctx context.Context, fn func(*db.Queries) error) error {
	err := h.access.Store.InWorkspace(ctx, principalFrom(ctx).Workspace, fn)
	if errors.Is(err, pgx.ErrNoRows) {
		return access.ErrNotFound
	}
	return err
}

func toSource(row db.Source, plan scheduling) (apiserver.Source, error) {
	schedule := scheduleOf(row, plan)
	source := apiserver.Source{
		Id: row.ID, Name: row.Name, Integration: row.Integration, Enabled: row.Enabled,
		CreatedAt: row.CreatedAt, Config: map[string]string{}, Schedule: &schedule,
	}
	source.Environment = environmentOf(row.Environment)
	source.CreatedBy, source.DeletedBy = textPointer(row.CreatedBy), textPointer(row.DeletedBy)
	source.DeletedAt = timePointer(row.DeletedAt.Time, row.DeletedAt.Valid)
	source.PurgeRequestedAt = timePointer(row.PurgeRequestedAt.Time, row.PurgeRequestedAt.Valid)
	source.PurgeRequestedBy = textPointer(row.PurgeRequestedBy)
	if row.EndsOn.Valid {
		source.EndsOn = &openapi_types.Date{Time: row.EndsOn.Time}
	}
	return source, json.Unmarshal(row.Config, &source.Config)
}

// ListSources implements apiserver.StrictServerInterface.
func (h *handlers) ListSources(
	ctx context.Context, request apiserver.ListSourcesRequestObject,
) (apiserver.ListSourcesResponseObject, error) {
	if isTrue(request.Params.Deleted) {
		return h.deletedSources(ctx)
	}
	sources := apiserver.ListSources200JSONResponse{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.ListSources(ctx)
		if err != nil {
			return err
		}
		plan, err := loadScheduling(ctx, q)
		if err != nil {
			return err
		}
		p := principalFrom(ctx)
		for _, row := range rows {
			if !p.MayUseSource(row.ID) {
				continue
			}
			source, err := toSource(row, plan)
			if err != nil {
				return err
			}
			sources = append(sources, source)
		}
		return nil
	})
	return sources, err
}

// GetSource implements apiserver.StrictServerInterface.
func (h *handlers) GetSource(
	ctx context.Context, request apiserver.GetSourceRequestObject,
) (apiserver.GetSourceResponseObject, error) {
	var source apiserver.Source
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		source, err = h.source(ctx, q, request.Id)
		return err
	})
	return apiserver.GetSource200JSONResponse(source), err
}

// CreateSource implements apiserver.StrictServerInterface.
func (h *handlers) CreateSource(
	ctx context.Context, request apiserver.CreateSourceRequestObject,
) (apiserver.CreateSourceResponseObject, error) {
	body := request.Body
	if body == nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > maxNameLength {
		return nil, badRequestError{message: "name is required and must be at most 200 characters"}
	}
	if err := h.checkConfig(body.Integration, body.Config); err != nil {
		return nil, err
	}
	config, err := json.Marshal(body.Config)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	params := db.CreateSourceParams{
		WorkspaceID: p.Workspace, Name: body.Name, Integration: body.Integration,
		Config: config, CreatedBy: pgtype.Text{String: p.Actor(), Valid: true},
	}
	if err := setSourceLifecycle(&params, body); err != nil {
		return nil, err
	}
	source, err := h.storeSource(ctx, params, body.ScannerId)
	return apiserver.CreateSource201JSONResponse(source), err
}

// sourceForSystem returns the name of a source for the same system, if any. The
// order of list settings does not matter.
func (h *handlers) sourceForSystem(
	ctx context.Context, q *db.Queries, params db.CreateSourceParams,
) (string, error) {
	meta, ok := h.connectors(params.Integration)
	if !ok {
		return "", fmt.Errorf("integration %q has no metadata", params.Integration)
	}
	var system map[string]string
	if err := json.Unmarshal(params.Config, &system); err != nil {
		return "", fmt.Errorf("read the new source's settings: %w", err)
	}
	return ingest.SourceForSystem(ctx, q, meta, system)
}

// A source may only have the integration's settings, with all required ones.
func (h *handlers) checkConfig(integration string, config map[string]string) error {
	meta, ok := h.connectors(integration)
	if !ok {
		return noSuchIntegration(integration)
	}
	declared := map[string]bool{}
	var problems []string
	for _, field := range meta.Config {
		declared[field.Name] = true
		if field.Required && field.Default == "" && config[field.Name] == "" {
			problems = append(problems, fmt.Sprintf("%s is required (%s)", field.Name, field.Help))
		}
	}
	problems = append(problems, undeclared(integration, config, declared)...)
	problems = append(problems, azureProblems(integration, config)...)
	if len(problems) > 0 {
		return badRequestError{message: strings.Join(problems, "; ")}
	}
	return nil
}

func undeclared(id string, config map[string]string, declared map[string]bool) []string {
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(config)) {
		if !declared[name] {
			problems = append(problems, fmt.Sprintf("%s is not a setting of integration %q", name, id))
		}
	}
	return problems
}

// Unlike run lists, this includes the warnings.
func (h *handlers) run(ctx context.Context, id uuid.UUID) (apiserver.Run, error) {
	var run apiserver.Run
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		row, err := q.GetRunByID(ctx, id)
		if err != nil {
			return err
		}
		runs, err := toRuns(ctx, q, []db.ScanRun{row})
		if err != nil {
			return err
		}
		run = runs[0]
		rows, err := q.ListRunWarnings(ctx, id)
		if err != nil {
			return fmt.Errorf("list the run's warnings: %w", err)
		}
		warnings := make([]apiserver.RunWarning, len(rows))
		for i, row := range rows {
			warnings[i] = apiserver.RunWarning{Code: row.Code, Message: row.Message, Count: int(row.Count)}
			if row.Unit.Valid {
				warnings[i].Unit = &row.Unit.String
			}
		}
		run.Warnings = &warnings
		return nil
	})
	return run, err
}

func toRuns(ctx context.Context, q *db.Queries, rows []db.ScanRun) ([]apiserver.Run, error) {
	runs := make([]apiserver.Run, 0, len(rows))
	for _, row := range rows {
		run, err := toRun(row)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, nameActors(ctx, q, runs)
}

func toRun(row db.ScanRun) (apiserver.Run, error) {
	run := apiserver.Run{
		Id: row.ID, SourceId: row.SourceID, Sequence: row.Sequence,
		Trigger: apiserver.RunTrigger(row.Trigger), Actor: row.Actor,
		State:     apiserver.RunState(row.State),
		CreatedAt: row.CreatedAt, Coverage: []apiserver.UnitCoverage{},
		StartedAt:  timePointer(row.StartedAt.Time, row.StartedAt.Valid),
		FinishedAt: timePointer(row.FinishedAt.Time, row.FinishedAt.Valid),
		Origin:     runOrigin(row),
	}
	if row.ScanRequestID.Valid {
		id := uuid.UUID(row.ScanRequestID.Bytes)
		run.ScanRequestId = &id
	}
	if len(row.Coverage) > 0 {
		if err := json.Unmarshal(row.Coverage, &run.Coverage); err != nil {
			return apiserver.Run{}, fmt.Errorf("decode run coverage: %w", err)
		}
	}
	if len(row.Statistics) > 0 {
		run.Statistics = &apiserver.RunStatistics{}
		if err := json.Unmarshal(row.Statistics, run.Statistics); err != nil {
			return apiserver.Run{}, fmt.Errorf("decode run statistics: %w", err)
		}
	}
	return run, nil
}

// GetRun implements apiserver.StrictServerInterface.
func (h *handlers) GetRun(
	ctx context.Context, request apiserver.GetRunRequestObject,
) (apiserver.GetRunResponseObject, error) {
	run, err := h.run(ctx, request.Id)
	return apiserver.GetRun200JSONResponse(run), err
}

// ListRuns implements apiserver.StrictServerInterface.
func (h *handlers) ListRuns(
	ctx context.Context, request apiserver.ListRunsRequestObject,
) (apiserver.ListRunsResponseObject, error) {
	limit, err := pageSize(request.Params.Limit, maxPage)
	if err != nil {
		return nil, err
	}
	after, err := runsAfter(request.Params.After)
	if err != nil {
		return nil, err
	}
	page := apiserver.ListRuns200JSONResponse{Runs: []apiserver.Run{}}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := listRuns(ctx, q, request.Params.SourceId, after, fetchSize(limit))
		if err != nil {
			return err
		}
		rows, more := trimPage(rows, limit)
		if page.Runs, err = toRuns(ctx, q, rows); err != nil {
			return err
		}
		if more {
			last := rows[len(rows)-1]
			next, err := encodeCursor(runCursor{Created: last.CreatedAt, ID: last.ID})
			if err != nil {
				return err
			}
			page.NextAfter = &next
		}
		return nil
	})
	return page, err
}

func listRuns(
	ctx context.Context, q *db.Queries, source *uuid.UUID, after runCursor, size int32,
) ([]db.ScanRun, error) {
	if source != nil {
		return q.ListSourceRuns(ctx, db.ListSourceRunsParams{
			SourceID: *source, Before: after.Created, BeforeID: after.ID, PageSize: size,
		})
	}
	return q.ListRuns(ctx, db.ListRunsParams{
		Before: after.Created, BeforeID: after.ID, PageSize: size,
	})
}

// A cursor before the newest run.
func firstRunsPage() runCursor {
	return runCursor{Created: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), ID: uuid.Max}
}

// No cursor means the newest run.
func runsAfter(value *string) (runCursor, error) {
	if value == nil || *value == "" {
		return firstRunsPage(), nil
	}
	cursor, err := decodeCursor[runCursor](value)
	if err == nil && (cursor.Created.IsZero() || cursor.ID == uuid.Nil) {
		err = badRequestError{message: "after is not a cursor from a previous page"}
	}
	return cursor, err
}

// Runs are listed newest first, then by ID.
type runCursor struct {
	Created time.Time `json:"t"`
	ID      uuid.UUID `json:"i"`
}

func optionalUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

func optionalText[T ~string](value *T) pgtype.Text {
	if value == nil || *value == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: string(*value), Valid: true}
}

func toRecord(row db.Inventory) (apiserver.Record, error) {
	record := apiserver.Record{
		ObjectId: row.ObjectID, SourceId: row.SourceID,
		Type: apiserver.RecordType(row.RecordType),
		Key:  row.Key, Kind: row.Kind, Unit: row.Unit, Presence: apiserver.RecordPresence(row.Presence),
		Unverified: row.Unverified, Version: int(row.Version), LastSeenAt: row.LastSeenAt,
	}
	return record, json.Unmarshal(row.Content, &record.Content)
}

func toRecords(rows []db.Inventory) ([]apiserver.Record, error) {
	records := make([]apiserver.Record, 0, len(rows))
	for _, row := range rows {
		record, err := toRecord(row)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// Records are sorted by key, source and type.
type recordCursor struct {
	Key    string    `json:"k"`
	Source uuid.UUID `json:"c"`
	Type   string    `json:"t"`
}

// ListRecords implements apiserver.StrictServerInterface.
func (h *handlers) ListRecords(
	ctx context.Context, request apiserver.ListRecordsRequestObject,
) (apiserver.ListRecordsResponseObject, error) {
	limit, err := pageSize(request.Params.Limit, maxRecordsPage)
	if err != nil {
		return nil, err
	}
	if err := cmp.Or(checkSearch(request.Params.Q, request.Params.Origin),
		checkEnum("type", request.Params.Type), checkEnum("presence", request.Params.Presence),
	); err != nil {
		return nil, err
	}
	after, err := decodeCursor[recordCursor](request.Params.After)
	if err != nil {
		return nil, err
	}
	query := recordQuery{
		params: request.Params, filter: recordFilter(request.Params), after: after, limit: limit,
	}
	page := apiserver.ListRecords200JSONResponse{Records: []apiserver.Record{}}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		return h.recordPage(ctx, q, query, (*apiserver.RecordPage)(&page))
	})
	return page, err
}

type recordQuery struct {
	params apiserver.ListRecordsParams
	filter db.CountRecordsParams
	after  recordCursor
	limit  int
}

func setNextRecords(page *apiserver.RecordPage, rows []db.Inventory, more bool) error {
	if !more {
		return nil
	}
	last := rows[len(rows)-1]
	next, err := encodeCursor(recordCursor{
		Key: last.Key, Source: last.SourceID, Type: last.RecordType,
	})
	if err != nil {
		return err
	}
	page.NextAfter = &next
	return nil
}

// recordPage fills a page of records. A bulk read is recorded in the audit log.
func (h *handlers) recordPage(
	ctx context.Context, q *db.Queries, query recordQuery, page *apiserver.RecordPage,
) error {
	f := query.filter
	rows, err := q.ListRecords(ctx, db.ListRecordsParams{
		RecordType: f.RecordType, Kind: f.Kind, Presence: f.Presence, SourceID: f.SourceID,
		Q: f.Q, Origin: f.Origin, Privileged: f.Privileged, ExpiringBefore: f.ExpiringBefore,
		NoOwner: f.NoOwner, LastUsedBefore: f.LastUsedBefore, Holder: f.Holder,
		Key: f.Key, AfterKey: query.after.Key, AfterSource: query.after.Source,
		AfterType: query.after.Type,
		PageSize:  fetchSize(query.limit),
	})
	if err != nil {
		return err
	}
	rows, more := trimPage(rows, query.limit)
	if page.Records, err = toRecords(rows); err != nil {
		return err
	}
	if err := setNextRecords(page, rows, more); err != nil {
		return err
	}
	if isTrue(query.params.IncludeTotal) {
		total, err := q.CountRecords(ctx, f)
		if err != nil {
			return err
		}
		page.Total = &total
	}
	if query.limit <= bulkReadRecords {
		return nil
	}
	return access.Record(ctx, q, principalFrom(ctx), access.Event{
		Action: "inventory.bulk_read", Outcome: access.OutcomeSucceeded,
		Detail: map[string]any{"limit": query.limit, "returned": len(rows)},
	})
}

// The generated code does not check enum values.
func checkEnum[E interface{ Valid() bool }](name string, value *E) error {
	if value != nil && !(*value).Valid() {
		return badRequestError{message: fmt.Sprintf("%s is not one of the values the API allows", name)}
	}
	return nil
}

// Zero means the newest page.
func beforeID(value *int64) (int64, error) {
	if value == nil {
		return 0, nil
	}
	if *value < 1 {
		return 0, badRequestError{message: "before_id must be an event ID, 1 or more"}
	}
	return *value, nil
}

// Limit from the API contract.
const maxSearchLength = 200

// The generated code does not check these limits.
func checkSearch[O interface{ Valid() bool }](q *string, origin *O) error {
	if q != nil && utf8.RuneCountInString(*q) > maxSearchLength {
		return badRequestError{message: fmt.Sprintf("q is longer than %d characters", maxSearchLength)}
	}
	if origin != nil && !(*origin).Valid() {
		return badRequestError{message: "origin must be internal, third_party, platform or unknown"}
	}
	return nil
}

func recordFilter(params apiserver.ListRecordsParams) db.CountRecordsParams {
	return db.CountRecordsParams{
		RecordType: optionalText(params.Type), Kind: optionalText(params.Kind),
		Presence: optionalText(params.Presence), SourceID: optionalUUID(params.SourceId),
		Q: optionalText(params.Q), Origin: optionalText(params.Origin),
		Privileged:     isTrue(params.Privileged),
		ExpiringBefore: optionalTime(params.ExpiringBefore),
		NoOwner:        isTrue(params.NoOwner),
		LastUsedBefore: optionalTime(params.LastUsedBefore),
		Holder:         optionalText(params.Holder),
		Key:            optionalText(params.Key),
	}
}

func optionalTime(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: *value, Valid: true}
}

// GetObject implements apiserver.StrictServerInterface.
func (h *handlers) GetObject(
	ctx context.Context, request apiserver.GetObjectRequestObject,
) (apiserver.GetObjectResponseObject, error) {
	detail := apiserver.ObjectDetail{ObjectId: request.Id}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		key, err := q.GetObjectKey(ctx, request.Id)
		if err != nil {
			return err
		}
		detail.Key = key
		endpoint := pgtype.Text{String: key, Valid: true}
		if detail.Records, err = queryRecords(q.ObjectRecords(ctx, key)); err != nil {
			return err
		}
		if detail.Outgoing, err = queryRecords(q.RelationshipsFrom(ctx, endpoint)); err != nil {
			return err
		}
		detail.Incoming, err = queryRecords(q.RelationshipsTo(ctx, endpoint))
		return err
	})
	return apiserver.GetObject200JSONResponse(detail), err
}

func queryRecords(rows []db.Inventory, err error) ([]apiserver.Record, error) {
	if err != nil {
		return nil, err
	}
	return toRecords(rows)
}

// GetObjectHistory implements apiserver.StrictServerInterface.
func (h *handlers) GetObjectHistory(
	ctx context.Context, request apiserver.GetObjectHistoryRequestObject,
) (apiserver.GetObjectHistoryResponseObject, error) {
	versions := apiserver.GetObjectHistory200JSONResponse{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		key, err := q.GetObjectKey(ctx, request.Id)
		if err != nil {
			return err
		}
		rows, err := q.ObjectVersions(ctx, key)
		if err != nil {
			return err
		}
		for _, row := range rows {
			version := apiserver.Version{
				SourceId: row.SourceID, Type: apiserver.RecordType(row.RecordType),
				Version: int(row.Version), RunId: row.RunID, RecordedAt: row.RecordedAt,
			}
			if err := json.Unmarshal(row.Content, &version.Content); err != nil {
				return err
			}
			versions = append(versions, version)
		}
		return nil
	})
	return versions, err
}

func listEvents(
	ctx context.Context, q *db.Queries, params apiserver.ListEventsParams, before int64, size int32,
) ([]db.ListEventsRow, error) {
	run, event := optionalUUID(params.RunId), optionalText(params.Event)
	if params.ObjectId != nil {
		return listObjectEvents(ctx, q, params, before, size)
	}
	if params.SourceId == nil {
		return q.ListEvents(ctx, db.ListEventsParams{
			RunID: run, Event: event, BeforeID: before, PageSize: size,
		})
	}
	rows, err := q.ListSourceEvents(ctx, db.ListSourceEventsParams{
		SourceID: *params.SourceId, RunID: run, Event: event, BeforeID: before,
		PageSize: size,
	})
	events := make([]db.ListEventsRow, len(rows))
	for i, row := range rows {
		events[i] = db.ListEventsRow(row)
	}
	return events, err
}

// An unknown object is not found.
func listObjectEvents(
	ctx context.Context, q *db.Queries, params apiserver.ListEventsParams, before int64, size int32,
) ([]db.ListEventsRow, error) {
	key, err := q.GetObjectKey(ctx, *params.ObjectId)
	if err != nil {
		return nil, fmt.Errorf("find object %s: %w", *params.ObjectId, err)
	}
	rows, err := q.ListObjectEvents(ctx, db.ListObjectEventsParams{
		Key: key, SourceID: optionalUUID(params.SourceId), RunID: optionalUUID(params.RunId),
		Event: optionalText(params.Event), BeforeID: before, PageSize: size,
	})
	if err != nil {
		return nil, fmt.Errorf("list the events of object %s: %w", *params.ObjectId, err)
	}
	events := make([]db.ListEventsRow, len(rows))
	for i, row := range rows {
		events[i] = db.ListEventsRow(row)
	}
	return events, nil
}

// ListEvents implements apiserver.StrictServerInterface.
func (h *handlers) ListEvents(
	ctx context.Context, request apiserver.ListEventsRequestObject,
) (apiserver.ListEventsResponseObject, error) {
	params := request.Params
	limit, err := pageSize(params.Limit, maxPage)
	if err != nil {
		return nil, err
	}
	before, err := beforeID(params.BeforeId)
	if err := cmp.Or(err, checkEnum("event", params.Event)); err != nil {
		return nil, err
	}
	page := apiserver.ListEvents200JSONResponse{Events: []apiserver.ChangeEvent{}}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := listEvents(ctx, q, params, before, fetchSize(limit))
		if err != nil {
			return err
		}
		rows, more := trimPage(rows, limit)
		for _, row := range rows {
			event := apiserver.ChangeEvent{
				Id: row.ID, SourceId: row.SourceID, RunId: row.RunID,
				Type: apiserver.RecordType(row.RecordType), Key: row.Key,
				Event:         apiserver.ChangeEventEvent(row.Event),
				ChangedFields: row.ChangedFields, OccurredAt: row.OccurredAt,
			}
			if row.ObjectID.Valid {
				id := uuid.UUID(row.ObjectID.Bytes)
				event.ObjectId = &id
			}
			page.Events = append(page.Events, event)
		}
		if more {
			page.NextBeforeId = &rows[len(rows)-1].ID
		}
		return nil
	})
	return page, err
}

// ListIntegrations implements apiserver.StrictServerInterface.
func (h *handlers) ListIntegrations(
	_ context.Context, _ apiserver.ListIntegrationsRequestObject,
) (apiserver.ListIntegrationsResponseObject, error) {
	integrations := apiserver.ListIntegrations200JSONResponse{}
	for _, meta := range h.connectorList {
		integrations = append(integrations, toIntegration(meta))
	}
	return integrations, nil
}

func toIntegration(meta sdk.Metadata) apiserver.Integration {
	integration := apiserver.Integration{
		Id: meta.ID, DisplayName: meta.DisplayName, Version: meta.Version,
		Settings: []apiserver.IntegrationSetting{}, Units: []apiserver.IntegrationUnit{},
	}
	for _, field := range meta.Config {
		setting := apiserver.IntegrationSetting{
			Name: field.Name, Help: field.Help, Required: field.Required,
		}
		if field.Default != "" {
			setting.Default = &field.Default
		}
		integration.Settings = append(integration.Settings, setting)
	}
	for _, unit := range meta.Units {
		produces := make([]apiserver.RecordType, 0, len(unit.Produces))
		for _, recordType := range unit.Produces {
			produces = append(produces, apiserver.RecordType(recordType))
		}
		integration.Units = append(integration.Units, apiserver.IntegrationUnit{
			Id: unit.ID, Instance: string(unit.Instance()), Required: unit.Required,
			Permissions: unit.Permissions, Produces: produces,
		})
	}
	return integration
}
