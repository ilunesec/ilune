package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

const (
	// Limits from the API contract.
	maxScannerSources = 100
	maxPingSources    = 500
	maxIntervalHours  = 2160
	maxVersionLength  = 100
	// Finished scan requests are shown this long, so that failures are seen.
	closedRequestsShown = 7 * 24 * time.Hour
)

// ListScanners implements apiserver.StrictServerInterface.
func (h *handlers) ListScanners(
	ctx context.Context, _ apiserver.ListScannersRequestObject,
) (apiserver.ListScannersResponseObject, error) {
	var scanners []apiserver.Scanner
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		var err error
		scanners, err = remoteScanners(ctx, q, pgtype.UUID{})
		return err
	})
	return apiserver.ListScanners200JSONResponse(scanners), err
}

// GetScanner implements apiserver.StrictServerInterface.
func (h *handlers) GetScanner(
	ctx context.Context, request apiserver.GetScannerRequestObject,
) (apiserver.GetScannerResponseObject, error) {
	scanner, err := h.scanner(ctx, request.Id)
	return apiserver.GetScanner200JSONResponse(scanner), err
}

// AddScanner implements apiserver.StrictServerInterface.
func (h *handlers) AddScanner(
	ctx context.Context, request apiserver.AddScannerRequestObject,
) (apiserver.AddScannerResponseObject, error) {
	if request.Body == nil {
		return nil, badRequestError{message: "a scanner's settings are required"}
	}
	settings, err := scannerSettings(apiserver.ScannerSettings{
		Name: request.Body.Name, Environment: request.Body.Environment,
		ExpectedIntervalHours: request.Body.ExpectedIntervalHours, Sources: request.Body.Sources,
	})
	if err != nil {
		return nil, err
	}
	lifetime, err := tokenLifetime(request.Body.ExpiresInDays)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	created, err := h.access.AddScanner(ctx, p, settings, lifetime)
	if err != nil {
		return nil, scannerError(err)
	}
	// The token is only shown now, so return it even if reading the scanner
	// fails.
	scanner, err := h.scanner(ctx, created.ScannerID)
	if err != nil {
		h.logger.Error("read a scanner just added", "scanner", created.ScannerID, "error", err)
		scanner = addedScanner(created.ScannerID, settings)
	}
	return apiserver.AddScanner201JSONResponse{
		Scanner: scanner, Token: createdToken(p, created),
	}, nil
}

// UpdateScanner implements apiserver.StrictServerInterface.
func (h *handlers) UpdateScanner(
	ctx context.Context, request apiserver.UpdateScannerRequestObject,
) (apiserver.UpdateScannerResponseObject, error) {
	if request.Body == nil {
		return nil, badRequestError{message: "a scanner's settings are required"}
	}
	settings, err := scannerSettings(*request.Body)
	if err != nil {
		return nil, err
	}
	if err := h.access.UpdateScanner(ctx, principalFrom(ctx), request.Id, settings); err != nil {
		return nil, scannerError(err)
	}
	scanner, err := h.scanner(ctx, request.Id)
	return apiserver.UpdateScanner200JSONResponse(scanner), err
}

// RetireScanner implements apiserver.StrictServerInterface.
func (h *handlers) RetireScanner(
	ctx context.Context, request apiserver.RetireScannerRequestObject,
) (apiserver.RetireScannerResponseObject, error) {
	if err := h.access.RetireScanner(ctx, principalFrom(ctx), request.Id); err != nil {
		return nil, err
	}
	return apiserver.RetireScanner204Response{}, nil
}

// ReplaceScannerToken implements apiserver.StrictServerInterface.
func (h *handlers) ReplaceScannerToken(
	ctx context.Context, request apiserver.ReplaceScannerTokenRequestObject,
) (apiserver.ReplaceScannerTokenResponseObject, error) {
	var days *int
	if request.Body != nil {
		days = request.Body.ExpiresInDays
	}
	lifetime, err := tokenLifetime(days)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	created, err := h.access.ReplaceScannerToken(ctx, p, request.Id, lifetime)
	if err != nil {
		return nil, scannerError(err)
	}
	return apiserver.ReplaceScannerToken201JSONResponse(createdToken(p, created)), nil
}

// RequestScannerScans implements apiserver.StrictServerInterface.
func (h *handlers) RequestScannerScans(
	ctx context.Context, request apiserver.RequestScannerScansRequestObject,
) (apiserver.RequestScannerScansResponseObject, error) {
	var sources []string
	override := false
	if request.Body != nil {
		if request.Body.Sources != nil {
			sources = *request.Body.Sources
		}
		override = isTrue(request.Body.OverrideDeletionThreshold)
	}
	if err := checkSourceRefs(sources); err != nil {
		return nil, err
	}
	err := h.access.RequestScans(ctx, principalFrom(ctx), request.Id, sources, override)
	if err != nil {
		return nil, scannerError(err)
	}
	scanner, err := h.scanner(ctx, request.Id)
	return apiserver.RequestScannerScans202JSONResponse(scanner), err
}

// Ping implements apiserver.StrictServerInterface.
func (h *handlers) Ping(
	ctx context.Context, request apiserver.PingRequestObject,
) (apiserver.PingResponseObject, error) {
	report, err := pingReport(request.Body)
	if err != nil {
		return nil, err
	}
	result, err := h.access.Ping(ctx, principalFrom(ctx), report)
	if errors.Is(err, access.ErrNotAScanner) {
		return nil, access.ErrForbidden
	}
	if err != nil {
		return nil, err
	}
	reply := apiserver.Ping200JSONResponse{
		Scanner: result.Scanner, Configured: result.Configured,
		NotDetected: result.NotDetected, NotAllowed: reportedSources(result.NotAllowed),
		ScanRequests: pendingScans(result.ScanRequests),
	}
	return reply, nil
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
		Source: source, Run: result.Run, Stopped: stopped,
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

func pingReport(body *apiserver.Ping) (access.ScannerReport, error) {
	switch {
	case body == nil:
		return access.ScannerReport{}, badRequestError{message: "a ping needs a body"}
	case !reportedText(body.Version, maxVersionLength) ||
		!reportedText(body.Host, record.MaxHostnameLength):
		return access.ScannerReport{}, badRequestError{
			message: fmt.Sprintf("version (at most %d characters) and host (at most %d) must be "+
				"printable ASCII without spaces", maxVersionLength, record.MaxHostnameLength),
		}
	case len(body.Sources) > maxPingSources:
		return access.ScannerReport{}, badRequestError{
			message: fmt.Sprintf("a ping may name at most %d sources", maxPingSources),
		}
	}
	report := access.ScannerReport{Version: body.Version, Host: body.Host, Run: isTrue(body.Run)}
	for _, source := range body.Sources {
		if !validReportedSource(source) {
			return access.ScannerReport{}, badRequestError{
				message: "each source needs a name of at most 200 characters and an integration",
			}
		}
		report.Sources = append(report.Sources, access.ReportedSource{
			Name: source.Name, Integration: source.Integration,
		})
	}
	return report, nil
}

// The same rule as for a scan's origin.hostname. It keeps out control
// characters.
var printableNoSpace = regexp.MustCompile(`^[!-~]+$`)

// reportedText reports whether a value from a scanner is empty, or printable
// ASCII without spaces and within limit.
func reportedText(text string, limit int) bool {
	return text == "" || (len(text) <= limit && printableNoSpace.MatchString(text))
}

// addedScanner builds the reply for a new scanner from its settings.
func addedScanner(id uuid.UUID, settings access.ScannerSettings) apiserver.Scanner {
	environment := apiserver.Environment(settings.Environment)
	scanner := apiserver.Scanner{
		Id: id, Name: settings.Name, Environment: &environment,
		Sources: []apiserver.ScannerSource{}, NotAllowed: []apiserver.ReportedSource{},
		ScanRequests: []apiserver.ScannerScanRequestState{},
	}
	if settings.ExpectedIntervalHours != nil {
		hours := int(*settings.ExpectedIntervalHours)
		scanner.ExpectedIntervalHours = &hours
	}
	return scanner
}

func validReportedSource(source apiserver.ReportedSource) bool {
	return source.Name != "" && len(source.Name) <= maxTokenName && source.Integration != "" &&
		len(source.Integration) <= 100
}

func scannerSettings(body apiserver.ScannerSettings) (access.ScannerSettings, error) {
	if strings.TrimSpace(body.Name) == "" || len(body.Name) > maxTokenName {
		return access.ScannerSettings{}, badRequestError{
			message: "name is required and must be at most 200 characters",
		}
	}
	if body.Sources == nil {
		return access.ScannerSettings{}, badRequestError{
			message: "sources is required; give [] for a scanner with no sources",
		}
	}
	if !slices.Contains(access.Environments, string(body.Environment)) {
		return access.ScannerSettings{}, badRequestError{
			message: "environment must be one of " + strings.Join(access.Environments, ", "),
		}
	}
	settings := access.ScannerSettings{
		Name: body.Name, Environment: string(body.Environment), Sources: body.Sources,
	}
	if hours := body.ExpectedIntervalHours; hours != nil {
		if *hours < 1 || *hours > maxIntervalHours {
			return access.ScannerSettings{}, badRequestError{
				message: fmt.Sprintf("expected_interval_hours must be between 1 and %d",
					maxIntervalHours),
			}
		}
		value := int32(*hours)
		settings.ExpectedIntervalHours = &value
	}
	return settings, checkSourceRefs(body.Sources)
}

func checkSourceRefs(refs []string) error {
	if len(refs) > maxScannerSources {
		return badRequestError{
			message: fmt.Sprintf("a scanner may name at most %d sources", maxScannerSources),
		}
	}
	for _, ref := range refs {
		if ref == "" || len(ref) > maxTokenName {
			return badRequestError{message: "each source is a name or ID of at most 200 characters"}
		}
	}
	return nil
}

func scannerError(err error) error {
	switch {
	case errors.Is(err, access.ErrScannerNameTaken):
		return conflictError{message: access.ErrScannerNameTaken.Error()}
	case errors.Is(err, access.ErrSourceEnded), errors.Is(err, access.ErrSourceDisabled):
		return conflictError{message: firstLine(err)}
	case errors.Is(err, access.ErrUnknownSource), errors.Is(err, access.ErrNotOnScannerList),
		errors.Is(err, access.ErrBadTokenRequest):
		return badRequestError{message: firstLine(err)}
	default:
		return err
	}
}

func (h *handlers) scanner(ctx context.Context, id uuid.UUID) (apiserver.Scanner, error) {
	var scanner apiserver.Scanner
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		found, err := remoteScanners(ctx, q, pgtype.UUID{Bytes: id, Valid: true})
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return access.ErrNotFound
		}
		scanner = found[0]
		return nil
	})
	return scanner, err
}

func remoteScanners(
	ctx context.Context, q *db.Queries, id pgtype.UUID,
) ([]apiserver.Scanner, error) {
	rows, err := q.ListScanners(ctx, id)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	parts, err := scannerParts(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	scanners := make([]apiserver.Scanner, 0, len(rows))
	for _, row := range rows {
		scanner, err := remoteScanner(row, parts)
		if err != nil {
			return nil, err
		}
		scanners = append(scanners, scanner)
	}
	return scanners, nil
}

// Data about scanners from other tables.
type scannerDetails struct {
	sources  map[uuid.UUID][]apiserver.ScannerSource
	requests map[uuid.UUID][]apiserver.ScannerScanRequestState
	expiries map[uuid.UUID]time.Time
}

func scannerParts(ctx context.Context, q *db.Queries, ids []uuid.UUID) (scannerDetails, error) {
	parts := scannerDetails{
		sources:  map[uuid.UUID][]apiserver.ScannerSource{},
		requests: map[uuid.UUID][]apiserver.ScannerScanRequestState{},
		expiries: map[uuid.UUID]time.Time{},
	}
	sources, err := q.ScannerSources(ctx, ids)
	if err != nil {
		return parts, err
	}
	for _, row := range sources {
		parts.sources[row.ScannerID] = append(parts.sources[row.ScannerID], scannerSource(row))
	}
	requests, err := q.ListScanRequests(ctx, db.ListScanRequestsParams{
		ScannerIds: ids, Since: time.Now().Add(-closedRequestsShown),
	})
	if err != nil {
		return parts, err
	}
	for _, row := range requests {
		parts.requests[row.ScannerID] = append(parts.requests[row.ScannerID], scanRequestState(row))
	}
	expiries, err := q.ScannerTokenExpiries(ctx, ids)
	for _, row := range expiries {
		parts.expiries[row.ScannerID] = row.ExpiresAt
	}
	return parts, err
}

func remoteScanner(row db.Scanner, parts scannerDetails) (apiserver.Scanner, error) {
	var notAllowed []apiserver.ReportedSource
	if err := json.Unmarshal(row.NotAllowed, &notAllowed); err != nil {
		return apiserver.Scanner{}, fmt.Errorf("read scanner %s's not-allowed sources: %w", row.ID, err)
	}
	environment := apiserver.Environment(row.Environment)
	scanner := apiserver.Scanner{
		Id: row.ID, Name: row.Name, Environment: &environment,
		CreatedBy: &row.CreatedBy, CreatedAt: &row.CreatedAt,
		RetiredAt:       timePointer(row.RetiredAt.Time, row.RetiredAt.Valid),
		LastContactAt:   timePointer(row.LastContactAt.Time, row.LastContactAt.Valid),
		ReportedVersion: textPointer(row.ReportedVersion), ReportedHost: textPointer(row.ReportedHost),
		NotAllowed: notAllowed, Sources: orEmpty(parts.sources[row.ID]),
		ScanRequests: orEmpty(parts.requests[row.ID]),
	}
	if expiry, ok := parts.expiries[row.ID]; ok {
		scanner.TokenExpiresAt = &expiry
	}
	if row.ExpectedIntervalHours.Valid {
		hours := int(row.ExpectedIntervalHours.Int32)
		scanner.ExpectedIntervalHours = &hours
		scanner.Late = !row.RetiredAt.Valid &&
			isLate(row.LastContactAt, row.CreatedAt, time.Duration(hours)*time.Hour)
	}
	return scanner, nil
}

// A scanner that never reported is measured from when it was added.
func isLate(lastContact pgtype.Timestamptz, added time.Time, interval time.Duration) bool {
	since := added
	if lastContact.Valid {
		since = lastContact.Time
	}
	return time.Since(since) > interval
}

func scannerSource(row db.ScannerSourcesRow) apiserver.ScannerSource {
	source := apiserver.ScannerSource{
		Id: row.SourceID, Name: row.Name, Integration: row.Integration,
		State: apiserver.NotDetected,
	}
	if row.ReportedAt.Valid {
		source.State = apiserver.Configured
		source.ReportedAt = &row.ReportedAt.Time
	}
	return source
}

func scanRequestState(row db.ListScanRequestsRow) apiserver.ScannerScanRequestState {
	state := apiserver.ScannerScanRequestStateState("pending")
	if row.Outcome.Valid {
		state = apiserver.ScannerScanRequestStateState(row.Outcome.String)
	}
	return apiserver.ScannerScanRequestState{
		Id: row.ID, ScannerId: row.ScannerID, SourceId: row.SourceID, SourceName: row.SourceName,
		Trigger:     apiserver.ScannerScanRequestStateTrigger(row.Trigger),
		RequestedBy: row.RequestedBy, RequestedAt: row.RequestedAt, Tries: int(row.Tries),
		State: state, ClosedAt: timePointer(row.ClosedAt.Time, row.ClosedAt.Valid),
	}
}

func reportedSources(sources []access.ReportedSource) []apiserver.ReportedSource {
	out := make([]apiserver.ReportedSource, len(sources))
	for i, source := range sources {
		out[i] = apiserver.ReportedSource{Name: source.Name, Integration: source.Integration}
	}
	return out
}

func pendingScans(scans []access.PendingScan) []apiserver.PendingScan {
	out := make([]apiserver.PendingScan, len(scans))
	for i, scan := range scans {
		out[i] = apiserver.PendingScan{
			Source: scan.Source, OverrideDeletionThreshold: scan.OverrideDeletionThreshold,
		}
	}
	return out
}

func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}
