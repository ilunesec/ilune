package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/experimental"
	"github.com/ilunesec/ilune/internal/findings"
	"github.com/ilunesec/ilune/internal/store/db"
)

// ListFindings implements apiserver.StrictServerInterface.
func (h *handlers) ListFindings(
	ctx context.Context, request apiserver.ListFindingsRequestObject,
) (apiserver.ListFindingsResponseObject, error) {
	query, limit, err := findingQuery(request.Params)
	if err != nil {
		return nil, err
	}
	page := apiserver.ListFindings200JSONResponse{Findings: []apiserver.Finding{}}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.ListFindings(ctx, query)
		if err != nil {
			return err
		}
		rows, more := trimPage(rows, limit)
		for _, row := range rows {
			finding, err := toFinding(row)
			if err != nil {
				return err
			}
			page.Findings = append(page.Findings, finding)
		}
		if more {
			last := rows[len(rows)-1]
			next, err := encodeCursor(findingCursor{LastSeen: last.LastSeen, ID: last.ID})
			if err != nil {
				return err
			}
			page.NextAfter = &next
		}
		return nil
	})
	return page, err
}

func findingQuery(params apiserver.ListFindingsParams) (db.ListFindingsParams, int, error) {
	if err := validFindingFilters(params); err != nil {
		return db.ListFindingsParams{}, 0, err
	}
	limit, err := pageSize(params.Limit, maxPage)
	if err != nil {
		return db.ListFindingsParams{}, 0, err
	}
	after, err := findingsAfter(params.After)
	if err != nil {
		return db.ListFindingsParams{}, 0, err
	}
	query := db.ListFindingsParams{
		CheckID: optionalText(params.Check), Severity: optionalText(params.Severity),
		ObjectID: optionalUUID(params.ObjectId), FirstSeenAfter: optionalTime(params.FirstSeenAfter),
		Before: after.LastSeen, BeforeID: after.ID, PageSize: fetchSize(limit),
	}
	if params.State != nil {
		query.Open = pgtype.Bool{Bool: *params.State == apiserver.Open, Valid: true}
	}
	return query, limit, nil
}

// findingCursor marks where a page of findings ends. Findings are sorted by
// last seen, newest first, then ID.
type findingCursor struct {
	LastSeen time.Time `json:"s"`
	ID       uuid.UUID `json:"f"`
}

// Without a cursor, start at the newest finding.
func findingsAfter(value *string) (findingCursor, error) {
	if value == nil || *value == "" {
		return findingCursor{LastSeen: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), ID: uuid.Max}, nil
	}
	cursor, err := decodeCursor[findingCursor](value)
	if err == nil && (cursor.LastSeen.IsZero() || cursor.ID == uuid.Nil) {
		err = badRequestError{message: "after is not a cursor from a previous page"}
	}
	return cursor, err
}

func validFindingFilters(params apiserver.ListFindingsParams) error {
	switch {
	case params.Check != nil && !params.Check.Valid():
		return badRequestError{message: fmt.Sprintf("check %q is not a check", *params.Check)}
	case params.Severity != nil && !params.Severity.Valid():
		return badRequestError{message: "severity must be high, medium or low"}
	case params.State != nil && !params.State.Valid():
		return badRequestError{message: "state must be open or resolved"}
	default:
		return nil
	}
}

func toFinding(row db.ListFindingsRow) (apiserver.Finding, error) {
	finding := apiserver.Finding{
		Id: row.ID, Check: apiserver.CheckId(row.CheckID),
		Severity: apiserver.FindingSeverity(row.Severity), ObjectId: row.ObjectID,
		ObjectKey: row.ObjectKey, SourceId: row.SourceID, Unit: row.Unit,
		FirstSeen: row.FirstSeen, LastSeen: row.LastSeen,
		ResolvedAt: timePointer(row.ResolvedAt.Time, row.ResolvedAt.Valid),
	}
	if row.ResolvedReason.Valid {
		reason := apiserver.FindingResolvedReason(row.ResolvedReason.String)
		finding.ResolvedReason = &reason
	}
	if err := json.Unmarshal(row.Records, &finding.Records); err != nil {
		return finding, fmt.Errorf("decode the records of finding %s: %w", row.ID, err)
	}
	if err := json.Unmarshal(row.Detail, &finding.Detail); err != nil {
		return finding, fmt.Errorf("decode the detail of finding %s: %w", row.ID, err)
	}
	return finding, nil
}

// GetFindingSummary implements apiserver.StrictServerInterface.
func (h *handlers) GetFindingSummary(
	ctx context.Context, _ apiserver.GetFindingSummaryRequestObject,
) (apiserver.GetFindingSummaryResponseObject, error) {
	summary := apiserver.GetFindingSummary200JSONResponse{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.FindingSummary(ctx)
		for _, row := range rows {
			summary = append(summary, apiserver.FindingCount{
				Check: apiserver.CheckId(row.CheckID), Open: row.Open,
				Severity: apiserver.FindingCountSeverity(row.Severity),
			})
		}
		return err
	})
	return summary, err
}

// ListPeople implements apiserver.StrictServerInterface.
func (h *handlers) ListPeople(
	ctx context.Context, request apiserver.ListPeopleRequestObject,
) (apiserver.ListPeopleResponseObject, error) {
	limit, err := pageSize(request.Params.Limit, maxPage)
	if err != nil {
		return nil, err
	}
	if err := checkPersonKey("key", request.Params.Key); err != nil {
		return nil, err
	}
	people := apiserver.ListPeople200JSONResponse{}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		params := db.ListPeopleParams{
			Q: optionalText(request.Params.Q), Key: optionalText(request.Params.Key),
			PageSize: int32(limit), //nolint:gosec // G115: limit is at most maxPage.
		}
		rows, err := q.ListPeople(ctx, params)
		if err != nil {
			return fmt.Errorf("list people (q %q, key %q, limit %d): %w",
				params.Q.String, params.Key.String, limit, err)
		}
		people, err = withCounts(ctx, q, rows)
		return err
	})
	return people, err
}

func withCounts(
	ctx context.Context, q *db.Queries, rows []db.ListPeopleRow,
) (apiserver.ListPeople200JSONResponse, error) {
	keys := make([]string, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, row.Key)
	}
	counts, err := q.PeopleCounts(ctx, keys)
	if err != nil {
		return nil, fmt.Errorf("count what %d people own (first %q): %w",
			len(keys), firstOf(keys), err)
	}
	owns := make(map[string]db.PeopleCountsRow, len(counts))
	for _, count := range counts {
		owns[count.OwnerKey] = count
	}
	people := make(apiserver.ListPeople200JSONResponse, 0, len(rows))
	for _, row := range rows {
		person := apiserver.Person{Key: row.Key, DisplayName: row.DisplayName, Contact: row.Contact}
		if row.AccountState != "" {
			state := apiserver.PersonAccountState(row.AccountState)
			person.AccountState = &state
		}
		count := owns[row.Key]
		person.Owns.Identities, person.Owns.Sole = count.Identities, count.Sole
		person.Owns.High, person.Owns.Medium = count.High, count.Medium
		person.Owns.Privileged = count.Privileged
		people = append(people, person)
	}
	return people, nil
}

func firstOf(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// ListOwners implements apiserver.StrictServerInterface.
func (h *handlers) ListOwners(
	ctx context.Context, request apiserver.ListOwnersRequestObject,
) (apiserver.ListOwnersResponseObject, error) {
	var owners []apiserver.Owner
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		owners, err = objectOwners(ctx, q, request.Id)
		return err
	})
	return apiserver.ListOwners200JSONResponse(owners), err
}

// objectOwners returns the owners from the sources, then the ones assigned by
// hand.
func objectOwners(ctx context.Context, q *db.Queries, object uuid.UUID) ([]apiserver.Owner, error) {
	key, err := q.GetObjectKey(ctx, object)
	if err != nil {
		return nil, err
	}
	source, err := q.SourceOwners(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("read the owners of %s: %w", key, err)
	}
	owners := []apiserver.Owner{}
	for _, row := range source {
		owner := apiserver.Owner{
			Key: row.Key, DisplayName: row.DisplayName, Contact: row.Contact,
			Method: apiserver.OwnerMethodSource, RefKind: &row.RefKind,
		}
		owner.AccountState = ownerState(row.AccountState)
		owners = append(owners, owner)
	}
	manual, err := q.ObjectManualOwners(ctx, object)
	if err != nil {
		return nil, fmt.Errorf("read the assigned owners of %s: %w", key, err)
	}
	for _, row := range manual {
		owners = append(owners, apiserver.Owner{
			Key: row.OwnerKey, DisplayName: row.DisplayName, Contact: row.Contact,
			Method: apiserver.OwnerMethodManual, AssignedBy: &row.AssignedBy, AssignedAt: &row.AssignedAt,
		})
	}
	return owners, nil
}

func ownerState(state string) *apiserver.OwnerAccountState {
	if state == "" {
		return nil
	}
	s := apiserver.OwnerAccountState(state)
	return &s
}

// AssignOwner implements apiserver.StrictServerInterface.
func (h *handlers) AssignOwner(
	ctx context.Context, request apiserver.AssignOwnerRequestObject,
) (apiserver.AssignOwnerResponseObject, error) {
	if request.Body == nil || strings.TrimSpace(request.Body.Key) == "" {
		return nil, badRequestError{message: "key is required: a person from GET /people"}
	}
	owner := request.Body.Key
	owners, err := h.changeOwner(ctx, request.Id, "owner.assigned", owner,
		func(q *db.Queries, p access.Principal) (bool, error) {
			return assignManualOwner(ctx, q, p, request.Id, owner)
		})
	return apiserver.AssignOwner200JSONResponse(owners), err
}

// assignManualOwner reports whether it added an owner. Assigning someone again
// changes nothing, even if no source names them any more. A new owner must be a
// person that a source names.
func assignManualOwner(
	ctx context.Context, q *db.Queries, p access.Principal, object uuid.UUID, owner string,
) (bool, error) {
	assigned, err := q.ObjectManualOwners(ctx, object)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(assigned, func(row db.ObjectManualOwnersRow) bool {
		return row.OwnerKey == owner
	}) {
		return false, nil
	}
	people, err := q.ListPeople(ctx, db.ListPeopleParams{
		Key: pgtype.Text{String: owner, Valid: true}, PageSize: 1,
	})
	if err != nil {
		return false, err
	}
	if len(people) == 0 {
		return false, badRequestError{message: fmt.Sprintf(
			"%q is not a person any source names as an owner; choose one from GET /people", owner)}
	}
	added, err := q.AddManualOwner(ctx, db.AddManualOwnerParams{
		WorkspaceID: p.Workspace, ObjectID: object, OwnerKey: owner,
		DisplayName: people[0].DisplayName, Contact: people[0].Contact, AssignedBy: p.Actor(),
	})
	return added > 0, err
}

// RemoveOwner implements apiserver.StrictServerInterface.
func (h *handlers) RemoveOwner(
	ctx context.Context, request apiserver.RemoveOwnerRequestObject,
) (apiserver.RemoveOwnerResponseObject, error) {
	owner := request.Params.Key
	owners, err := h.changeOwner(ctx, request.Id, "owner.removed", owner,
		func(q *db.Queries, _ access.Principal) (bool, error) {
			removed, err := q.RemoveManualOwner(ctx, db.RemoveManualOwnerParams{
				ObjectID: request.Id, OwnerKey: owner,
			})
			if err == nil && removed == 0 {
				return false, access.ErrNotFound
			}
			return true, err
		})
	return apiserver.RemoveOwner200JSONResponse(owners), err
}

// changeOwner changes an object's owners, records it in the audit log and
// evaluates the findings again. If nothing changed, it does neither. It returns
// the object's owners.
func (h *handlers) changeOwner(
	ctx context.Context, object uuid.UUID, action, owner string,
	change func(*db.Queries, access.Principal) (bool, error),
) ([]apiserver.Owner, error) {
	p := principalFrom(ctx)
	var owners []apiserver.Owner
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		key, err := q.GetObjectKey(ctx, object)
		if err != nil {
			return err
		}
		changed, err := change(q, p)
		if err != nil {
			return err
		}
		if !changed {
			owners, err = objectOwners(ctx, q, object)
			return err
		}
		if err := h.reevaluate(ctx, q, p.Workspace, key); err != nil {
			return err
		}
		if owners, err = objectOwners(ctx, q, object); err != nil {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: action, Target: object.String(), Outcome: access.OutcomeSucceeded,
			Detail: map[string]any{"object": key, "owner": owner},
		})
	})
	return owners, err
}

// noSuchIntegration refuses a new source of an integration that this control plane does not have.
func noSuchIntegration(id string) error {
	return badRequestError{message: cmp.Or(experimental.Missing(id),
		fmt.Sprintf("there is no integration %q", id))}
}

// withoutIntegration explains that this control plane does not have the integration of a source.
func withoutIntegration(id string) string {
	return cmp.Or(experimental.Missing(id),
		fmt.Sprintf("this control plane does not have integration %q", id))
}

func (h *handlers) reevaluate(
	ctx context.Context, q *db.Queries, workspace uuid.UUID, key string,
) error {
	sources, err := q.ObjectSources(ctx, key)
	if err != nil {
		return fmt.Errorf("find the sources of %s: %w", key, err)
	}
	for _, source := range sources {
		meta, ok := h.connectors(source.Integration)
		if !ok {
			return conflictError{message: "the owners cannot change, because the findings " +
				"cannot be evaluated again: " + withoutIntegration(source.Integration)}
		}
		_, err := findings.Evaluate(ctx, q, findings.Run{
			Workspace: workspace, Source: source.ID, ID: source.RunID, Meta: meta,
		})
		if err != nil {
			return errors.Join(fmt.Errorf("evaluate the findings of %s", source.ID), err)
		}
	}
	return nil
}
