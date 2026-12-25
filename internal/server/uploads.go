package server

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// UploadScan implements apiserver.StrictServerInterface.
func (h *handlers) UploadScan(
	ctx context.Context, request apiserver.UploadScanRequestObject,
) (apiserver.UploadScanResponseObject, error) {
	p := principalFrom(ctx)
	name, err := h.uploadSource(ctx, p, request.Id)
	if err != nil {
		return nil, err
	}
	override, err := h.uploadOverride(ctx, p, request.Id,
		isTrue(request.Params.OverrideDeletionThreshold))
	if err != nil {
		return nil, err
	}
	sender := clientFrom(ctx)
	upload := ingest.Upload{
		Workspace: p.Workspace, Source: name, SourceID: request.Id, Actor: p.Actor(),
		Stream: request.Body, ReadDeadline: readDeadlineFrom(ctx),
		OverrideDeletionThreshold: override.apply, OverrideRequest: override.request,
		ClientAddress: sender.Address, ClientAgent: sender.Agent,
	}
	if p.Scope == access.ScopeScanner {
		upload.ScannerToken = p.TokenID
	}
	result, err := h.ingest.Upload(ctx, upload)
	if err != nil {
		return nil, h.uploadRefusal(ctx, p, result.Run, err)
	}
	// The upload is stored, so report it even if the caller has gone. A failed
	// audit write is only logged.
	ctx = afterUpload(ctx)
	if err := h.access.Audit(ctx, p, uploadEvent(request.Id, result, override, sender)); err != nil {
		h.logger.Error("record an upload in the audit log", "run", result.Run, "error", err)
	}
	pending := h.recordUpload(ctx, p, request.Id, result)
	run, err := h.run(ctx, result.Run)
	if err != nil {
		return nil, err
	}
	unseen, held := unitNames(result.Unseen), unitNames(result.UnseenHeld)
	absent := unitNames(result.UnseenAbsent)
	run.Unseen, run.UnseenHeld, run.UnseenAbsent = &unseen, &held, &absent
	run.ScanRequests = pending
	return apiserver.UploadScan201JSONResponse(run), nil
}

// uploadRefusal answers a failed upload. If a scanner may no longer upload, the
// refusal is recorded with the run that had started.
func (h *handlers) uploadRefusal(
	ctx context.Context, p access.Principal, run uuid.UUID, err error,
) error {
	switch {
	case errors.Is(err, ingest.ErrScannerNotAllowed) && run == uuid.Nil:
		return h.refuse(ctx, p, "UploadScan")
	case errors.Is(err, ingest.ErrScannerNotAllowed):
		denied := access.Event{
			Action: "access.denied", Target: "UploadScan", Outcome: access.OutcomeDenied,
			Detail: map[string]any{"run": run},
		}
		if err := h.access.Audit(ctx, p, denied); err != nil {
			h.logger.Error("record a refusal in the audit log", "run", run, "error", err)
		}
		return access.ErrForbidden
	case errors.Is(err, ingest.ErrSourceDisabled):
		return conflictError{message: err.Error()}
	case errors.Is(err, ingest.ErrRefused):
		return badRequestError{message: err.Error()}
	default:
		return err
	}
}

// An empty list, never nil.
func unitNames(units []record.Unit) []string {
	names := make([]string, len(units))
	for i, unit := range units {
		names[i] = string(unit)
	}
	return names
}

// A scanner token may only upload to its scanner's sources.
func (h *handlers) uploadSource(
	ctx context.Context, p access.Principal, id uuid.UUID,
) (string, error) {
	if !p.MayUseSource(id) {
		return "", h.refuse(ctx, p, "UploadScan")
	}
	var name string
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		source, err := q.GetSource(ctx, id)
		name = source.Name
		return err
	})
	return name, err
}
