package access

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// ReportedSource is a source in a scanner's configuration file. A ping sends
// only its name and integration, never its settings.
type ReportedSource struct {
	Name        string `json:"name"`
	Integration string `json:"integration"`
	// SignIn is the result of a test of the sign-in, if the ping carries one.
	SignIn *SignInReport `json:"-"`
}

// SignInReport is a sign-in that a scanner tested AgeSeconds ago. Result is one
// of the words that the API contract lists.
type SignInReport struct {
	Result     string
	AgeSeconds int32
}

// ScannerReport is what a scanner says about itself. Ilune cannot verify it. An
// upload reports no sources.
type ScannerReport struct {
	Version string
	Host    string
	Sources []ReportedSource
	// Run is set by ilune run, which runs the scans in the reply. Only its pings
	// count towards ScanRequestTries.
	Run bool
}

// PendingScan is a scan that was requested and that the scanner should run.
type PendingScan struct {
	Source                    string
	OverrideDeletionThreshold bool
}

// PingResult is Ilune's answer to a ping:
//
//   - Configured: reported sources that are on the scanner's list
//   - NotAllowed: reported sources that are not on the list
//   - NotDetected: listed sources that the ping did not report
//   - ScanRequests: scans waiting for the scanner
type PingResult struct {
	Scanner      string
	Configured   []string
	NotAllowed   []ReportedSource
	NotDetected  []string
	ScanRequests []PendingScan
}

// Ping records what a scanner reports about its sources. Sources are matched by
// name and integration. A source that is not on the scanner's list is shown as
// not allowed, and is not created. A ping never adds to the list.
func (s *Service) Ping(ctx context.Context, p Principal, report ScannerReport) (PingResult, error) {
	if p.Scope != ScopeScanner {
		return PingResult{}, ErrNotAScanner
	}
	result := PingResult{
		Configured: []string{}, NotAllowed: []ReportedSource{},
		NotDetected: []string{},
	}
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		name, err := lockScanner(ctx, q, p.ScannerID)
		if err != nil {
			return err
		}
		result.Scanner = name
		listed, err := q.ScannerSources(ctx, []uuid.UUID{p.ScannerID})
		if err != nil {
			return err
		}
		reported := matchReport(listed, report.Sources, &result)
		if err := recordPing(ctx, q, p.ScannerID, report, result.NotAllowed); err != nil {
			return err
		}
		if err := q.MarkReportedSources(ctx, db.MarkReportedSourcesParams{
			ScannerID: p.ScannerID, Reported: reported,
		}); err != nil {
			return err
		}
		if err := recordSignIns(ctx, q, p.ScannerID, listed, report.Sources); err != nil {
			return err
		}
		result.ScanRequests, err = deliverScanRequests(ctx, q, p.ScannerID, report.Run)
		return err
	})
	if err != nil {
		return PingResult{}, fmt.Errorf("record the scanner's ping: %w", err)
	}
	return result, nil
}

// listedIndex returns where the reported source is on the list, or -1.
func listedIndex(listed []db.ScannerSourcesRow, source ReportedSource) int {
	return slices.IndexFunc(listed, func(row db.ScannerSourcesRow) bool {
		return row.Name == source.Name && row.Integration == source.Integration
	})
}

// recordPing stores the contact and the reported sources that are not allowed.
func recordPing(
	ctx context.Context, q *db.Queries, scanner uuid.UUID, report ScannerReport,
	notAllowed []ReportedSource,
) error {
	encoded, err := notAllowedJSON(notAllowed)
	if err != nil {
		return err
	}
	return recordContact(ctx, q, scanner, report, encoded)
}

// recordSignIns stores the sign-in results of the reported sources that are on
// the scanner's list.
func recordSignIns(
	ctx context.Context, q *db.Queries, scanner uuid.UUID, listed []db.ScannerSourcesRow,
	sources []ReportedSource,
) error {
	for _, source := range sources {
		i := listedIndex(listed, source)
		if source.SignIn == nil || i < 0 {
			continue
		}
		if err := q.RecordCheckedSignIn(ctx, db.RecordCheckedSignInParams{
			ScannerID: scanner, SourceID: listed[i].SourceID, Result: source.SignIn.Result,
			AgeSeconds: source.SignIn.AgeSeconds,
		}); err != nil {
			return err
		}
	}
	return nil
}

// matchReport fills result with the reported sources, listed or not. It returns
// the IDs of the listed ones.
func matchReport(
	listed []db.ScannerSourcesRow, sources []ReportedSource, result *PingResult,
) []uuid.UUID {
	reported := []uuid.UUID{}
	for _, source := range sources {
		i := listedIndex(listed, source)
		if i < 0 {
			result.NotAllowed = append(result.NotAllowed, source)
			continue
		}
		if !slices.Contains(reported, listed[i].SourceID) {
			reported = append(reported, listed[i].SourceID)
			result.Configured = append(result.Configured, source.Name)
		}
	}
	for _, row := range listed {
		if !slices.Contains(reported, row.SourceID) {
			result.NotDetected = append(result.NotDetected, row.Name)
		}
	}
	return reported
}

// Uploaded describes an upload. Stopped means that the scan failed or was
// cancelled. Such a scan does not close other scanners' requests. SignIn is what
// the upload shows about signing in, or "" if it shows nothing.
type Uploaded struct {
	Source, Run uuid.UUID
	Stopped     bool
	SignIn      string
}

// RecordUpload closes the scan requests for an uploaded source:
//
//   - A scan that finished closes every scanner's request, whoever
//     uploaded it.
//   - A stopped scan closes only the uploading scanner's request, so that
//     other scanners still try.
//
// For a scanner token, it also records that the scanner was in contact and has
// the source in its file, and returns the scans still waiting for it. A pipeline
// scanner never pings, so only its uploads show which sources its file has.
func (s *Service) RecordUpload(
	ctx context.Context, p Principal, upload Uploaded, report ScannerReport,
) ([]PendingScan, error) {
	if p.Scope != ScopeScanner {
		err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
			return closeRequests(ctx, q, uuid.Nil, upload)
		})
		if err != nil {
			return nil, fmt.Errorf("close the source's scan requests after an upload: %w", err)
		}
		return nil, nil
	}
	var pending []PendingScan
	err := s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		var err error
		pending, err = recordScannerUpload(ctx, q, p.ScannerID, upload, report)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("record the scanner's upload: %w", err)
	}
	return pending, nil
}

// recordScannerUpload is RecordUpload for a scanner token.
func recordScannerUpload(
	ctx context.Context, q *db.Queries, scanner uuid.UUID, upload Uploaded, report ScannerReport,
) ([]PendingScan, error) {
	if _, err := lockScanner(ctx, q, scanner); err != nil {
		return nil, err
	}
	if err := recordContact(ctx, q, scanner, report, nil); err != nil {
		return nil, err
	}
	if err := q.MarkUploadedSource(ctx, db.MarkUploadedSourceParams{
		ScannerID: scanner, SourceID: upload.Source,
	}); err != nil {
		return nil, err
	}
	if upload.SignIn != "" {
		if err := q.RecordScannedSignIn(ctx, db.RecordScannedSignInParams{
			ScannerID: scanner, RunID: upload.Run, Result: upload.SignIn,
		}); err != nil {
			return nil, err
		}
	}
	if err := q.LinkRunToScanRequest(ctx, db.LinkRunToScanRequestParams{
		RunID: upload.Run, ScannerID: scanner,
	}); err != nil {
		return nil, err
	}
	if err := closeRequests(ctx, q, scanner, upload); err != nil {
		return nil, err
	}
	return deliverScanRequests(ctx, q, scanner, false)
}

// closeRequests closes the source's open requests after an upload. If the scan
// stopped, it closes only the request of the uploading scanner. A scanner of
// uuid.Nil means no scanner uploaded it.
func closeRequests(ctx context.Context, q *db.Queries, scanner uuid.UUID, upload Uploaded) error {
	switch {
	case !upload.Stopped:
		return q.CloseSourceScanRequests(ctx, db.CloseSourceScanRequestsParams{
			SourceID: upload.Source, Outcome: "uploaded",
		})
	case scanner == uuid.Nil:
		return nil
	}
	return q.CloseScanRequests(ctx, db.CloseScanRequestsParams{
		ScannerID: scanner, Outcome: pgtype.Text{String: "uploaded", Valid: true},
		SourceIds: []uuid.UUID{upload.Source},
	})
}

// recordContact stores what the scanner reported. An upload passes nil for
// notAllowed, which keeps the list from the last ping.
func recordContact(
	ctx context.Context, q *db.Queries, id uuid.UUID, report ScannerReport, notAllowed []byte,
) error {
	return q.RecordScannerContact(ctx, db.RecordScannerContactParams{
		ID: id, NotAllowed: notAllowed,
		Version: pgtype.Text{String: report.Version, Valid: report.Version != ""},
		Host:    pgtype.Text{String: report.Host, Valid: report.Host != ""},
	})
}

// deliverScanRequests returns the scanner's open requests. If countTry is true,
// as for a ping from ilune run, requests already sent ScanRequestTries times are
// marked as failed, and the others count one more try. Uploads do not count. A
// scanner pings once per run but uploads many sources in it, so a request could
// fail during the run that completes it.
func deliverScanRequests(
	ctx context.Context, q *db.Queries, id uuid.UUID, countTry bool,
) ([]PendingScan, error) {
	if countTry {
		if err := q.FailExhaustedScanRequests(ctx, db.FailExhaustedScanRequestsParams{
			ScannerID: id, MaxTries: ScanRequestTries,
		}); err != nil {
			return nil, err
		}
	}
	rows, err := q.DeliverScanRequests(ctx, db.DeliverScanRequestsParams{
		ScannerID: id, CountTry: countTry,
	})
	if err != nil {
		return nil, err
	}
	pending := make([]PendingScan, 0, len(rows))
	for _, row := range rows {
		pending = append(pending, PendingScan{
			Source: row.SourceName, OverrideDeletionThreshold: row.OverrideDeletionThreshold,
		})
	}
	slices.SortFunc(pending, func(a, b PendingScan) int {
		return strings.Compare(a.Source, b.Source)
	})
	return pending, nil
}
