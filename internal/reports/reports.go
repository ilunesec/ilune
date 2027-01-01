// Package reports builds Ilune's reports as tables, for the web app and for CSV
// download.
package reports

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

// The reports.
const (
	CredentialExpiry   = "credential_expiry" //nolint:gosec // G101: a report name.
	StaleAndOrphaned   = "stale_and_orphaned"
	Privileged         = "privileged"
	ChangesAndCoverage = "changes_and_coverage"
)

// Titles lists the reports in order, with their titles.
var Titles = []struct{ Name, Title string }{
	{CredentialExpiry, "Credential expiry"},
	{StaleAndOrphaned, "Stale and orphaned NHIs"},
	{Privileged, "Privileged NHIs"},
	{ChangesAndCoverage, "Changes and coverage"},
}

// ErrUnknown means no report has the name.
var ErrUnknown = errors.New("no such report")

// Time periods used by the reports.
const (
	day            = 24 * time.Hour
	RotationPeriod = 90 * day
	// DefaultPeriod is used by the changes report if no period is given.
	DefaultPeriod = 7 * day
)

// ExpiryWindows are how far ahead the expiry report can look.
var ExpiryWindows = []time.Duration{30 * day, 60 * day, 90 * day}

// Table is a report. Refs has one entry for each row, in the same order.
type Table struct {
	Name    string     `json:"name"`
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	Refs    []RowRef   `json:"-"`
	// info has one entry for each row, in the same order.
	info []rowInfo
}

// RowRef says what a row is about. ObjectID is nil if there is no page to link
// to, for example if Ilune has no record of a credential's holder.
type RowRef struct {
	SourceID uuid.UUID
	ObjectID *uuid.UUID
}

func (t *Table) addRow(cells []string, object pgtype.UUID, info rowInfo) {
	ref := RowRef{SourceID: info.source.ID}
	if object.Valid {
		id := uuid.UUID(object.Bytes)
		ref.ObjectID = &id
	}
	t.Rows = append(t.Rows, cells)
	t.Refs = append(t.Refs, ref)
	t.info = append(t.info, info)
}

// Request says which report to build.
type Request struct {
	Name string
	Now  time.Time
	// Since and Until set the period of the changes report.
	Since, Until time.Time
	// Window is one of ExpiryWindows. Zero means the longest.
	Window time.Duration
}

var builders = map[string]func(context.Context, *db.Queries, Request, *Table) error{
	CredentialExpiry: credentialExpiry,
	StaleAndOrphaned: func(ctx context.Context, q *db.Queries, _ Request, t *Table) error {
		return staleAndOrphaned(ctx, q, t)
	},
	Privileged: func(ctx context.Context, q *db.Queries, _ Request, t *Table) error {
		return privileged(ctx, q, t)
	},
	ChangesAndCoverage: changesAndCoverage,
}

// Build builds a report. q must be in a transaction for a workspace.
func Build(ctx context.Context, q *db.Queries, request Request) (Table, error) {
	build, ok := builders[request.Name]
	if !ok {
		return Table{}, fmt.Errorf("%w %q", ErrUnknown, request.Name)
	}
	table := Table{Name: request.Name, Rows: [][]string{}, Refs: []RowRef{}}
	for _, report := range Titles {
		if report.Name == request.Name {
			table.Title = report.Title
		}
	}
	if err := build(ctx, q, request, &table); err != nil {
		return Table{}, fmt.Errorf("build the %s report: %w", request.Name, err)
	}
	return table, nil
}

// credentialExpiry lists credentials that have expired, expire within the
// window or never expire. It also lists resource keys that are due for
// rotation, whatever the window.
func credentialExpiry(ctx context.Context, q *db.Queries, request Request, table *Table) error {
	now, window := request.Now, request.Window
	if window == 0 {
		window = ExpiryWindows[len(ExpiryWindows)-1]
	}
	table.Columns = []string{
		"source", "record_type", "key", "kind", "name", "holder", "expiry", "created_at", "status",
	}
	rows, err := q.ReportCredentialExpiry(ctx, db.ReportCredentialExpiryParams{
		WindowEnd: now.Add(window), RotationCutoff: now.Add(-RotationPeriod),
	})
	for _, row := range rows {
		table.addRow([]string{
			row.Source, row.RecordType, row.Key, row.Kind, row.Name, row.Holder, row.Expiry,
			row.CreatedAt, expiryStatus(row, now),
		}, row.ObjectID, rowInfo{table: MainTable, source: Source{row.SourceID, row.Source}})
	}
	return err
}

func expiryStatus(row db.ReportCredentialExpiryRow, now time.Time) string {
	var statuses []string
	if row.Expiry == "none" {
		statuses = append(statuses, "no expiry")
	} else if expiry, err := time.Parse(time.RFC3339, row.Expiry); err == nil {
		statuses = append(statuses, expiryWindow(expiry, now))
	}
	created, err := time.Parse(time.RFC3339, row.CreatedAt)
	if row.Kind == "key" && err == nil && created.Before(now.Add(-RotationPeriod)) {
		statuses = append(statuses, "not rotated")
	}
	return strings.Join(statuses, "; ")
}

func expiryWindow(expiry, now time.Time) string {
	if expiry.Before(now) {
		return "expired"
	}
	for _, window := range ExpiryWindows {
		if expiry.Before(now.Add(window)) {
			return fmt.Sprintf("expires within %d days", window/day)
		}
	}
	return ""
}

func staleAndOrphaned(ctx context.Context, q *db.Queries, table *Table) error {
	table.Columns = []string{"source", "key", "name", "issue", "last_used_at"}
	rows, err := q.ReportStaleAndOrphaned(ctx)
	for _, row := range rows {
		info := rowInfo{table: MainTable, source: Source{row.SourceID, row.Source}}
		if row.Issue == "usage_not_measured" {
			info.table = UsageNotMeasuredTable
		}
		table.addRow([]string{row.Source, row.Key, row.Name, row.Issue, row.LastUsedAt},
			pgtype.UUID{Bytes: row.ObjectID, Valid: true}, info)
	}
	return err
}

// privileged lists the privileged grants of each identity, from every source.
// grant_source is the source of the grant. earlier_read is true if the last
// scan did not send the grant again, for example because it was partial or
// removals were held. The grant may no longer exist.
func privileged(ctx context.Context, q *db.Queries, table *Table) error {
	table.Columns = []string{
		"source", "key", "name", "origin", "grant", "target", "target_name", "earlier_read",
		"grant_source",
	}
	rows, err := q.ReportPrivileged(ctx)
	for _, row := range rows {
		info := rowInfo{
			table: MainTable, source: Source{row.SourceID, row.Source},
			grant: Source{row.GrantSourceID, row.GrantSource},
		}
		if row.EarlierRead {
			info.table = EarlierReadTable
		}
		table.addRow([]string{
			row.Source, row.Key, row.Name, row.Origin, row.GrantName, row.Target, row.TargetName,
			strconv.FormatBool(row.EarlierRead), row.GrantSource,
		}, row.ObjectID, info)
	}
	return err
}

// changesAndCoverage lists the changes in the period, then the units that the
// latest scans did not read completely.
func changesAndCoverage(ctx context.Context, q *db.Queries, request Request, table *Table) error {
	table.Columns = []string{"section", "source", "at", "event", "record_type", "key", "detail"}
	changes, err := q.ReportChanges(ctx, db.ReportChangesParams{
		Since: request.Since, Until: request.Until,
	})
	if err != nil {
		return err
	}
	for _, row := range changes {
		table.addRow([]string{
			"change", row.Source, row.OccurredAt.UTC().Format(time.RFC3339), row.Event,
			row.RecordType, row.Key, row.ChangedFields,
		}, row.ObjectID, rowInfo{table: MainTable, source: Source{row.SourceID, row.Source}})
	}
	return coverageRows(ctx, q, table)
}

func coverageRows(ctx context.Context, q *db.Queries, table *Table) error {
	sources, err := q.ListSources(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, source := range sources {
		names[source.ID.String()] = source.Name
	}
	latest, err := q.LatestRuns(ctx)
	if err != nil {
		return err
	}
	for _, run := range latest {
		if err := incompleteUnits(run, names[run.SourceID.String()], table); err != nil {
			return err
		}
	}
	return nil
}

func incompleteUnits(run db.LatestRunsRow, source string, table *Table) error {
	var units []struct {
		Unit, Status, Reason string
	}
	if len(run.Coverage) > 0 {
		if err := json.Unmarshal(run.Coverage, &units); err != nil {
			return fmt.Errorf("decode the coverage of run %s: %w", run.ID, err)
		}
	}
	for _, unit := range units {
		if unit.Status != "complete" {
			table.addRow([]string{
				"coverage", source, timeText(run.FinishedAt.Time, run.FinishedAt.Valid),
				unit.Status, "", unit.Unit, unit.Reason,
			}, pgtype.UUID{},
				rowInfo{table: CoverageTable, source: Source{run.SourceID, source}})
		}
	}
	return nil
}

func timeText(t time.Time, valid bool) string {
	if !valid {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// WriteCSV writes the table as CSV. A cell that starts with =, +, -, @, a tab
// or a carriage return gets a single quote, so that a spreadsheet does not run
// it as a formula.
func WriteCSV(w io.Writer, table Table) error {
	out := csv.NewWriter(w)
	if err := out.Write(neutralised(table.Columns)); err != nil {
		return fmt.Errorf("write the %s report: %w", table.Name, err)
	}
	for _, row := range table.Rows {
		if err := out.Write(neutralised(row)); err != nil {
			return fmt.Errorf("write the %s report: %w", table.Name, err)
		}
	}
	out.Flush()
	return out.Error()
}

func neutralised(cells []string) []string {
	safe := make([]string, len(cells))
	for i, cell := range cells {
		if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
			cell = "'" + cell
		}
		safe[i] = cell
	}
	return safe
}
