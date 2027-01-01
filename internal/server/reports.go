package server

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/reports"
	"github.com/ilunesec/ilune/internal/store/db"
)

// ListReports implements apiserver.StrictServerInterface.
func (h *handlers) ListReports(
	_ context.Context, _ apiserver.ListReportsRequestObject,
) (apiserver.ListReportsResponseObject, error) {
	list := apiserver.ListReports200JSONResponse{}
	for _, report := range reports.Titles {
		list = append(list, struct {
			Name  apiserver.ReportName `json:"name"`
			Title string               `json:"title"`
		}{Name: apiserver.ReportName(report.Name), Title: report.Title})
	}
	return list, nil
}

// GetReport implements apiserver.StrictServerInterface.
func (h *handlers) GetReport(
	ctx context.Context, request apiserver.GetReportRequestObject,
) (apiserver.GetReportResponseObject, error) {
	limit := request.Params.Limit
	if limit != nil && *limit < 0 {
		return nil, badRequestError{message: "limit must be 0 or more"}
	}
	built, err := h.report(ctx, request.Name, request.Params.Since, request.Params.Until,
		(*int)(request.Params.WindowDays))
	if err != nil {
		return nil, err
	}
	table := built.table
	var sections *[]apiserver.ReportSection
	var rowSources *[]apiserver.ReportSource
	if limit != nil {
		table, sections, rowSources = limitedReport(table, *limit)
	}
	refs := make([]apiserver.ReportRowRef, 0, len(table.Refs))
	for _, ref := range table.Refs {
		refs = append(refs, apiserver.ReportRowRef{SourceId: ref.SourceID, ObjectId: ref.ObjectID})
	}
	return apiserver.GetReport200JSONResponse{
		Name: request.Name, Title: table.Title, Columns: table.Columns, Rows: table.Rows,
		RowRefs: &refs, BuiltAt: &built.at, Coverage: &built.coverage,
		Sections: sections, RowSources: rowSources,
	}, nil
}

// limitedReport is reports.Limit with the totals and sources as the API gives
// them.
func limitedReport(
	whole reports.Table, limit int,
) (reports.Table, *[]apiserver.ReportSection, *[]apiserver.ReportSource) {
	table, sections, sources := reports.Limit(whole, limit)
	totals := make([]apiserver.ReportSection, 0, len(sections))
	for _, section := range sections {
		totals = append(totals, apiserver.ReportSection{
			Name: apiserver.ReportSectionName(section.Name), Total: section.Total,
		})
	}
	named := make([]apiserver.ReportSource, 0, len(sources))
	for _, source := range sources {
		named = append(named, apiserver.ReportSource{SourceId: source.ID, Source: source.Name})
	}
	return table, &totals, &named
}

// DownloadReport implements apiserver.StrictServerInterface.
func (h *handlers) DownloadReport(
	ctx context.Context, request apiserver.DownloadReportRequestObject,
) (apiserver.DownloadReportResponseObject, error) {
	built, err := h.report(ctx, request.Name, request.Params.Since, request.Params.Until,
		(*int)(request.Params.WindowDays))
	if err != nil {
		return nil, err
	}
	table := built.table
	var out bytes.Buffer
	if err := reports.WriteCSV(&out, table); err != nil {
		return nil, err
	}
	// A report is still returned if the audit log cannot be written. The
	// failure is logged.
	p := principalFrom(ctx)
	err = h.access.Audit(ctx, p, access.Event{
		Action: "report.downloaded", Target: table.Name, Outcome: access.OutcomeSucceeded,
		Detail: map[string]any{"rows": len(table.Rows)},
	})
	if err != nil {
		h.logger.Error("record a report download in the audit log", "report", table.Name,
			"actor", p.Actor(), "error", err)
	}
	builtAt, coverage := built.at.Format(time.RFC3339), coverageHeader(built.coverage)
	return apiserver.DownloadReport200TextcsvResponse{
		Body: &out, ContentLength: int64(out.Len()),
		Headers: apiserver.DownloadReport200ResponseHeaders{
			IluneReportBuiltAt: &builtAt, IluneReportCoverage: &coverage,
		},
	}, nil
}

type builtReport struct {
	table    reports.Table
	at       time.Time
	coverage []apiserver.ReportCoverage
}

func (h *handlers) report(
	ctx context.Context, name apiserver.ReportName, since, until *time.Time, windowDays *int,
) (builtReport, error) {
	if !name.Valid() {
		return builtReport{}, access.ErrNotFound
	}
	window, err := expiryWindow(name, windowDays)
	if err != nil {
		return builtReport{}, err
	}
	now := time.Now().UTC()
	// Statuses such as "expired" are as of this time.
	built := builtReport{at: now}
	request := reports.Request{Name: string(name), Now: now, Until: now, Window: window}
	if until != nil {
		request.Until = *until
	}
	request.Since = request.Until.Add(-reports.DefaultPeriod)
	if since != nil {
		request.Since = *since
	}
	if !request.Since.Before(request.Until) {
		return builtReport{}, badRequestError{message: "since must be before until"}
	}
	// Use one snapshot, so that a new scan cannot make the coverage differ from
	// the rows.
	err = h.access.Store.InWorkspaceSnapshot(ctx, principalFrom(ctx).Workspace,
		func(q *db.Queries) error {
			var err error
			if built.table, err = reports.Build(ctx, q, request); err != nil {
				return err
			}
			built.coverage, err = h.reportCoverage(ctx, q)
			return err
		})
	if errors.Is(err, reports.ErrUnknown) {
		return builtReport{}, access.ErrNotFound
	}
	return built, err
}

// Only the credential expiry report has a window. Zero means the default.
func expiryWindow(name apiserver.ReportName, days *int) (time.Duration, error) {
	if days == nil || name != reports.CredentialExpiry {
		return 0, nil
	}
	for _, window := range reports.ExpiryWindows {
		if *days == int(window/(24*time.Hour)) {
			return window, nil
		}
	}
	return 0, badRequestError{message: "window_days must be 30, 60 or 90"}
}
