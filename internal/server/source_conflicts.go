package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/sdk"
)

// The field of a new source that is not one of its settings.
const fieldName = "name"

// insertSource fails if the name is taken or another source covers the same
// system.
func (h *handlers) insertSource(
	ctx context.Context, q *db.Queries, params db.CreateSourceParams,
) (uuid.UUID, error) {
	meta, ok := h.connectors(params.Integration)
	if !ok {
		return uuid.Nil, fmt.Errorf("integration %q has no metadata", params.Integration)
	}
	conflicts, err := sourceConflicts(ctx, q, meta, params)
	if err != nil {
		return uuid.Nil, err
	}
	if len(conflicts) > 0 {
		// The detail names only the first one, so that it stays one sentence.
		return uuid.Nil, badRequestError{message: conflicts[0].Detail, fields: conflicts}
	}
	id, err := q.CreateSource(ctx, params)
	// A source added at the same moment is seen only by the unique indexes, and
	// the failed transaction cannot read it.
	switch {
	case store.ViolatesUnique(err, "sources_name"):
		return uuid.Nil, refusedFields(nameTaken(params.Name))
	case store.ViolatesUnique(err, "sources_system"):
		return uuid.Nil, refusedFields(apiserver.FieldError{
			Field: systemField(meta), Detail: "another source already covers this system",
		})
	}
	return id, err
}

func nameTaken(name string) apiserver.FieldError {
	return apiserver.FieldError{
		Field: fieldName, Detail: fmt.Sprintf("a source named %q already exists", name),
	}
}

// systemField is the field to show a taken system on: the integration's first
// required setting, such as the tenant ID, or else its first setting. An
// integration without settings leaves only the name.
func systemField(meta sdk.Metadata) string {
	if i := slices.IndexFunc(meta.Config, isRequired); i >= 0 {
		return meta.Config[i].Name
	}
	if len(meta.Config) > 0 {
		return meta.Config[0].Name
	}
	return fieldName
}

func isRequired(field sdk.ConfigField) bool { return field.Required }

// sourceConflicts returns what a new source has in common with others: first
// its system, then its name. Deleted sources, which only Administrators see,
// are not read. The order of list settings does not matter.
func sourceConflicts(
	ctx context.Context, q *db.Queries, meta sdk.Metadata, params db.CreateSourceParams,
) ([]apiserver.FieldError, error) {
	var system map[string]string
	if err := json.Unmarshal(params.Config, &system); err != nil {
		return nil, fmt.Errorf("read the new source's settings: %w", err)
	}
	other, err := ingest.SourceForSystem(ctx, q, meta, system)
	if err != nil {
		return nil, err
	}
	var conflicts []apiserver.FieldError
	if other != "" {
		conflict := apiserver.FieldError{
			Field: systemField(meta), Detail: fmt.Sprintf("source %q already covers this system", other),
		}
		if conflicts, err = addConflict(ctx, q, conflicts, conflict, other); err != nil {
			return nil, err
		}
	}
	return addConflict(ctx, q, conflicts, nameTaken(params.Name), params.Name)
}

// addConflict adds the conflict, with its source, if a source has the name.
func addConflict(
	ctx context.Context, q *db.Queries, conflicts []apiserver.FieldError,
	conflict apiserver.FieldError, name string,
) ([]apiserver.FieldError, error) {
	row, err := q.GetSourceByName(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return conflicts, nil
	} else if err != nil {
		return nil, fmt.Errorf("find the source %q: %w", name, err)
	}
	conflict.Source = &apiserver.ConflictingSource{Id: row.ID, Name: row.Name}
	return append(conflicts, conflict), nil
}
