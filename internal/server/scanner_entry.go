package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/internal/store/db"
)

// GetScannerEntry implements apiserver.StrictServerInterface.
func (h *handlers) GetScannerEntry(
	ctx context.Context, request apiserver.GetScannerEntryRequestObject,
) (apiserver.GetScannerEntryResponseObject, error) {
	var row db.Source
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		row, err = q.GetSource(ctx, request.Id)
		return err
	})
	if err != nil {
		return nil, err
	}
	meta, ok := h.connectors(row.Integration)
	if !ok {
		return nil, conflictError{message: withoutIntegration(row.Integration)}
	}
	source := scanconfig.EntrySource{Name: row.Name, Env: row.Environment.String}
	if err := json.Unmarshal(row.Config, &source.Settings); err != nil {
		return nil, fmt.Errorf("read the settings of source %s: %w", row.ID, err)
	}
	if request.Params.CredentialType != nil {
		source.CredentialType = *request.Params.CredentialType
	}
	entry, err := scanconfig.RenderEntry(source, meta)
	if err != nil {
		return nil, entryError(err)
	}
	return apiserver.GetScannerEntry200JSONResponse{
		CredentialType: entry.CredentialType, CredentialTypes: scanconfig.CredentialTypes(meta),
		Entry: entry.Text,
	}, nil
}

// A wrong credential type gets 400. Source settings that cannot give an entry
// get 409.
func entryError(err error) error {
	switch {
	case errors.Is(err, scanconfig.ErrCredentialType):
		return badRequestError{message: err.Error()}
	case errors.Is(err, scanconfig.ErrNoEntry):
		return conflictError{message: err.Error()}
	}
	return err
}
