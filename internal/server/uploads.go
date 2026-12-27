package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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

func uploadEvent(
	source uuid.UUID, result ingest.Result, override overrideChoice, sender client,
) access.Event {
	event := access.Event{
		Action: "scan.uploaded", Target: result.Run.String(), Outcome: access.OutcomeSucceeded,
		Detail: map[string]any{
			"source": source, "outcome": result.Outcome,
			"override_deletion_threshold": result.Overridden,
		},
	}
	switch {
	case override.apply && !result.Overridden:
		event.Detail["override_from"] = "scan_request_unconfirmed:" + override.request.String()
	case override.from != "":
		event.Detail["override_from"] = override.from
	}
	if origin := originOf(sender, result.Reported); origin != nil {
		event.Detail["origin"] = origin
	}
	return event
}

// overrideChoice says whether to override the deletion threshold, and who
// asked.
type overrideChoice struct {
	apply bool
	// from is one of:
	//
	//   - "caller": a person or API token asked
	//   - "scan_request:<id>": a requested scan asked
	//   - "scanner_ignored": a scanner asked without such a request
	//   - "": nobody asked
	from string
	// The scan request that asked for the override, if any. It is checked again
	// before the scan is applied, because it may have been cancelled or
	// changed. If it cannot be confirmed, the audit event says
	// "scan_request_unconfirmed:<id>".
	request uuid.UUID
}

// uploadOverride decides whether to override the deletion threshold. A person
// or API token with the Operator role can ask for it. A scanner can only
// override if an Operator's open scan request for that scanner and source asked
// for it. So someone who controls the scanner's machine cannot turn this
// protection off.
func (h *handlers) uploadOverride(
	ctx context.Context, p access.Principal, source uuid.UUID, asked bool,
) (overrideChoice, error) {
	switch {
	case !asked:
		return overrideChoice{}, nil
	case p.Scope != access.ScopeScanner:
		return overrideChoice{apply: true, from: "caller"}, nil
	}
	var request uuid.UUID
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		request, err = q.OverrideRequestOf(ctx, db.OverrideRequestOfParams{
			ScannerID: p.ScannerID, SourceID: source,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	switch {
	case err != nil:
		return overrideChoice{}, fmt.Errorf("find the scan request that asked for the override: %w",
			err)
	case request == uuid.Nil:
		return overrideChoice{from: "scanner_ignored"}, nil
	}
	return overrideChoice{apply: true, from: "scan_request:" + request.String(), request: request},
		nil
}

// recordUpload closes the scan requests that the upload completes, and returns
// the scans still waiting for the scanner. The upload is already stored, so a
// failure is only logged. The scanner gets the requests at its next ping or
// upload.
func (h *handlers) recordUpload(
	ctx context.Context, p access.Principal, source uuid.UUID, result ingest.Result,
) *[]apiserver.PendingScan {
	var report access.ScannerReport
	if p.Scope == access.ScopeScanner {
		report = h.uploadReport(p, result)
	}
	stopped := result.Outcome == record.OutcomeFailed || result.Outcome == record.OutcomeCancelled
	pending, err := h.access.RecordUpload(ctx, p, access.Uploaded{
		Source: source, Run: result.Run, Stopped: stopped, SignIn: shownSignIn(result),
	}, report)
	if err != nil {
		h.logger.Error("record an upload's scan requests", "source", source, "actor", p.Actor(),
			"run", result.Run, "error", err)
		return nil
	}
	if p.Scope != access.ScopeScanner {
		return nil
	}
	scans := pendingScans(pending)
	return &scans
}

// uploadReport takes the scanner's host and version from its upload. The
// version is only used if it is valid.
func (h *handlers) uploadReport(p access.Principal, result ingest.Result) access.ScannerReport {
	var report access.ScannerReport
	if result.Reported != nil {
		report.Host = result.Reported.Hostname
	}
	if reportedText(result.Runtime, maxVersionLength) {
		report.Version = result.Runtime
	} else {
		h.logger.Warn("a scanner's upload names a version that is not printable ASCII without "+
			"spaces, or longer than the limit; its earlier version is kept",
			"scanner", p.ScannerID, "run", result.Run, "length", len(result.Runtime))
	}
	return report
}
