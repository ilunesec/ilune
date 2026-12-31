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
	source, err := entrySource(row, request.Params)
	if err != nil {
		return nil, err
	}
	entry, err := scanconfig.RenderEntry(source, meta)
	if err != nil {
		return nil, entryError(err)
	}
	response := apiserver.GetScannerEntry200JSONResponse{
		CredentialType: entry.CredentialType, CredentialTypes: scanconfig.CredentialTypes(meta),
		Entry: entry.Text,
	}
	if entry.SecretEnv != "" {
		response.SecretEnv = &entry.SecretEnv
	}
	return response, nil
}

// entrySource joins what Ilune holds about a source with what the caller gave.
func entrySource(
	row db.Source, given apiserver.GetScannerEntryParams,
) (scanconfig.EntrySource, error) {
	source := scanconfig.EntrySource{Name: row.Name, Env: row.Environment.String}
	if err := json.Unmarshal(row.Config, &source.Settings); err != nil {
		return source, fmt.Errorf("read the settings of source %s: %w", row.ID, err)
	}
	if given.CredentialType != nil {
		source.CredentialType = *given.CredentialType
	}
	if given.ClientId != nil {
		source.ClientID = given.ClientId.String()
	}
	if given.CertificateFile != nil {
		source.CertificateFile = *given.CertificateFile
	}
	if given.TokenEnv != nil {
		source.TokenEnv = *given.TokenEnv
	}
	return source, nil
}

// A wrong credential type or value gets 400. Source settings that cannot give an entry
// get 409.
func entryError(err error) error {
	switch {
	case errors.Is(err, scanconfig.ErrCredentialType), errors.Is(err, scanconfig.ErrValue):
		return badRequestError{message: err.Error()}
	case errors.Is(err, scanconfig.ErrNoEntry):
		return conflictError{message: err.Error()}
	}
	return err
}
