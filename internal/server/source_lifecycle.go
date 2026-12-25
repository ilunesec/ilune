package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/findings"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

// Changing, disabling, deleting and purging a source.

// addToScanner adds a source to a scanner's list. It locks the scanner, so that
// it cannot be retired at the same time.
func addToScanner(ctx context.Context, q *db.Queries, workspace, scanner, source uuid.UUID) error {
	if _, err := q.LockScanner(ctx, scanner); errors.Is(err, pgx.ErrNoRows) {
		return badRequestError{message: fmt.Sprintf("scanner %s is not an active scanner", scanner)}
	} else if err != nil {
		return fmt.Errorf("lock scanner %s: %w", scanner, err)
	}
	return q.AddScannerSources(ctx, db.AddScannerSourcesParams{
		WorkspaceID: workspace, ScannerID: scanner, SourceIds: []uuid.UUID{source},
	})
}

func (h *handlers) storeSource(
	ctx context.Context, params db.CreateSourceParams, scanner *uuid.UUID,
) (apiserver.Source, error) {
	p := principalFrom(ctx)
	var source apiserver.Source
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		id, err := h.insertSource(ctx, q, params)
		if err != nil {
			return err
		}
		detail := map[string]any{"name": params.Name, "integration": params.Integration}
		if scanner != nil {
			if err := addToScanner(ctx, q, params.WorkspaceID, *scanner, id); err != nil {
				return err
			}
			detail["scanner"] = scanner.String()
		}
		source, err = h.source(ctx, q, id)
		if err != nil {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "source.created", Target: id.String(), Outcome: access.OutcomeSucceeded,
			Detail: detail,
		})
	})
	return source, err
}

// insertSource fails if the name is taken or another source covers the same
// system.
func (h *handlers) insertSource(
	ctx context.Context, q *db.Queries, params db.CreateSourceParams,
) (uuid.UUID, error) {
	other, err := h.sourceForSystem(ctx, q, params)
	if err != nil {
		return uuid.Nil, err
	}
	if other != "" {
		return uuid.Nil, badRequestError{
			message: fmt.Sprintf("source %q already covers this system", other),
		}
	}
	id, err := q.CreateSource(ctx, params)
	switch {
	case store.ViolatesUnique(err, "sources_name"):
		return uuid.Nil, badRequestError{
			message: fmt.Sprintf("a source named %q already exists", params.Name),
		}
	case store.ViolatesUnique(err, "sources_system"):
		return uuid.Nil, badRequestError{message: "another source already covers this system"}
	}
	return id, err
}

// UpdateSource implements apiserver.StrictServerInterface.
func (h *handlers) UpdateSource(
	ctx context.Context, request apiserver.UpdateSourceRequestObject,
) (apiserver.UpdateSourceResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, badRequestError{message: "the source's settings are required"}
	}
	environment, endsOn, err := lifecycleValues(body.Environment, body.EndsOn)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	var source apiserver.Source
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		if _, err := q.UpdateSource(ctx, db.UpdateSourceParams{
			ID: request.Id, Environment: environment, EndsOn: endsOn, Enabled: body.Enabled,
		}); err != nil {
			return err
		}
		if !body.Enabled {
			if err := cancelSourceRequests(ctx, q, request.Id); err != nil {
				return err
			}
		}
		if source, err = h.source(ctx, q, request.Id); err != nil {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "source.changed", Target: request.Id.String(), Outcome: access.OutcomeSucceeded,
			Detail: map[string]any{
				"environment": source.Environment, "ends_on": source.EndsOn, "enabled": body.Enabled,
			},
		})
	})
	return apiserver.UpdateSource200JSONResponse(source), err
}

func cancelSourceRequests(ctx context.Context, q *db.Queries, source uuid.UUID) error {
	return q.CloseSourceScanRequests(ctx, db.CloseSourceScanRequestsParams{
		SourceID: source, Outcome: "cancelled",
	})
}

// DeleteSource implements apiserver.StrictServerInterface.
func (h *handlers) DeleteSource(
	ctx context.Context, request apiserver.DeleteSourceRequestObject,
) (apiserver.DeleteSourceResponseObject, error) {
	p := principalFrom(ctx)
	var deleted deletion
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		if deleted, err = deleteSource(ctx, q, request.Id, p.Actor()); err != nil ||
			deleted.refused != "" {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "source.deleted", Target: request.Id.String(), Outcome: access.OutcomeSucceeded,
			Detail: map[string]any{"name": deleted.name},
		})
	})
	if err != nil {
		return nil, err
	}
	if deleted.refused != "" {
		return nil, conflictError{message: deleted.refused}
	}
	// The source is deleted, so evaluate findings even if the caller has gone.
	h.ingest.EvaluateDependents(context.WithoutCancel(ctx), p.Workspace, deleted.dependents,
		slog.String("deleted_source", request.Id.String()))
	return apiserver.DeleteSource204Response{}, nil
}

// The result of deleting a source. refused says why it was not deleted.
type deletion struct {
	name, refused string
	dependents    []findings.Dependent
}

// deleteSource deletes a source, unless an upload is still running, because the
// rest of the upload would be refused. The source is locked, so that no scan
// starts. Abandoned runs are marked as failed, so they do not block deletion. A
// refusal is not an error, so that this is still saved. Requests and findings
// are handled before the delete, because they are hidden afterwards.
func deleteSource(
	ctx context.Context, q *db.Queries, source uuid.UUID, actor string,
) (deletion, error) {
	if _, err := q.LockSource(ctx, source); err != nil {
		return deletion{}, err
	}
	if err := ingest.FailAbandonedRuns(ctx, q, source); err != nil {
		return deletion{}, err
	}
	if _, err := q.ActiveRun(ctx, source); err == nil {
		return deletion{
			refused: "an upload of the source is still being stored; delete it once that finishes",
		}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return deletion{}, fmt.Errorf("find an unfinished run of %s: %w", source, err)
	}
	if err := cancelSourceRequests(ctx, q, source); err != nil {
		return deletion{}, err
	}
	dependents, err := handOverFindings(ctx, q, source)
	if err != nil {
		return deletion{}, err
	}
	name, err := q.DeleteSource(ctx, db.DeleteSourceParams{
		ID: source, DeletedBy: pgtype.Text{String: actor, Valid: true},
	})
	return deletion{name: name, dependents: dependents}, err
}

// handOverFindings moves findings that another source also reports to that
// source. It returns the identities in other sources that must be evaluated
// again.
func handOverFindings(
	ctx context.Context, q *db.Queries, source uuid.UUID,
) ([]findings.Dependent, error) {
	if err := q.LockFindings(ctx); err != nil {
		return nil, fmt.Errorf("lock the findings: %w", err)
	}
	if err := q.RepointFindingsAwayFrom(ctx, source); err != nil {
		return nil, fmt.Errorf("point the findings of %s at other sources: %w", source, err)
	}
	return findings.SourceDependents(ctx, q, source)
}

// PurgeSource implements apiserver.StrictServerInterface. The scheduler deletes
// the data later.
func (h *handlers) PurgeSource(
	ctx context.Context, request apiserver.PurgeSourceRequestObject,
) (apiserver.PurgeSourceResponseObject, error) {
	p := principalFrom(ctx)
	var source apiserver.Source
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		row, err := q.RequestPurge(ctx, db.RequestPurgeParams{
			ID: request.Id, RequestedBy: pgtype.Text{String: p.Actor(), Valid: true},
		})
		if err != nil {
			return err
		}
		if source, err = toSource(row, scheduling{}); err != nil {
			return err
		}
		return access.Record(ctx, q, p, access.Event{
			Action: "source.purge_requested", Target: request.Id.String(),
			Outcome: access.OutcomeSucceeded, Detail: map[string]any{"name": row.Name},
		})
	})
	return apiserver.PurgeSource202JSONResponse(source), err
}

func (h *handlers) deletedSources(
	ctx context.Context,
) (apiserver.ListSources200JSONResponse, error) {
	if p := principalFrom(ctx); !p.Role.AtLeast(access.RoleAdministrator) {
		return nil, h.refuse(ctx, p, "ListSources")
	}
	sources := apiserver.ListSources200JSONResponse{}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.ListDeletedSources(ctx)
		if err != nil {
			return err
		}
		for _, row := range rows {
			source, err := toSource(row, scheduling{})
			if err != nil {
				return err
			}
			sources = append(sources, source)
		}
		return nil
	})
	return sources, err
}
