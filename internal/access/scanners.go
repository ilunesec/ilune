package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store"
	"github.com/ilunesec/ilune/internal/store/db"
)

const (
	// ScanRequestTries is how many times ilune run can be sent a scan request
	// without uploading the source. At the next ping from ilune run, the request
	// is marked as failed.
	ScanRequestTries = 3
	// tokenOverlap is how long an old scanner token works after it is replaced.
	// This gives time to update the pipeline's secret.
	tokenOverlap = 24 * time.Hour
)

// Errors about scanners that are safe to show to a caller.
var (
	ErrScannerNameTaken = errors.New("an active scanner already has this name")
	ErrNotOnScannerList = errors.New("the source is not on the scanner's list")
	ErrNotAScanner      = errors.New("only a scanner token can ping")
	ErrSourceEnded      = errors.New("the source is past its end date, so it is no longer scanned")
	ErrSourceDisabled   = errors.New("the source is disabled, so it is not scanned")
)

// Environments are the allowed environments of scanners and sources.
var Environments = []string{"production", "pre-production", "staging", "testing", "development"}

// ScannerSettings are a scanner's settings. Sources lists the sources it may
// scan, by ID or name.
type ScannerSettings struct {
	Name                  string
	Environment           string
	ExpectedIntervalHours *int32
	Sources               []string
}

// AddScanner adds a scanner and returns its token, which is shown once. The
// token has the Operator role. Only a signed-in Operator or Administrator can
// do this.
func (s *Service) AddScanner(
	ctx context.Context, p Principal, settings ScannerSettings, lifetime time.Duration,
) (CreatedToken, error) {
	if err := checkScannerCaller(p, lifetime); err != nil {
		return CreatedToken{}, err
	}
	var created CreatedToken
	err := s.inTokenTx(ctx, p, RoleOperator, func(tq tokenQueries) error {
		id, err := insertScanner(ctx, tq.Queries, p, settings)
		if err != nil {
			return err
		}
		created, err = insertScannerToken(ctx, tq, p, id,
			scannerTokenRequest(settings.Name, lifetime))
		return err
	})
	if err != nil {
		return CreatedToken{}, fmt.Errorf("add a scanner: %w", err)
	}
	return created, nil
}

func insertScanner(
	ctx context.Context, q *db.Queries, p Principal, settings ScannerSettings,
) (uuid.UUID, error) {
	sources, err := resolveSources(ctx, q, settings.Sources)
	if err != nil {
		return uuid.Nil, err
	}
	id, err := q.CreateScanner(ctx, db.CreateScannerParams{
		WorkspaceID: p.Workspace, Name: settings.Name, Environment: settings.Environment,
		ExpectedIntervalHours: optionalInt(settings.ExpectedIntervalHours),
		CreatedBy:             p.Actor(),
	})
	if store.ViolatesUnique(err, "scanners_name") {
		return uuid.Nil, ErrScannerNameTaken
	}
	if err != nil {
		return uuid.Nil, err
	}
	if err := q.AddScannerSources(ctx, db.AddScannerSourcesParams{
		WorkspaceID: p.Workspace, ScannerID: id, SourceIds: sources,
	}); err != nil {
		return uuid.Nil, err
	}
	return id, Record(ctx, q, p, Event{
		Action: "scanner.added", Target: id.String(), Outcome: OutcomeSucceeded,
		Detail: map[string]any{
			"name": settings.Name, "environment": settings.Environment, "sources": sources,
		},
	})
}

// UpdateScanner changes a scanner's settings. It cancels requests for sources
// removed from the list.
func (s *Service) UpdateScanner(
	ctx context.Context, p Principal, id uuid.UUID, settings ScannerSettings,
) error {
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if _, err := lockScanner(ctx, q, id); err != nil {
			return err
		}
		sources, err := resolveSources(ctx, q, settings.Sources)
		if err != nil {
			return err
		}
		err = q.UpdateScanner(ctx, db.UpdateScannerParams{
			ID: id, Name: settings.Name, Environment: settings.Environment,
			ExpectedIntervalHours: optionalInt(settings.ExpectedIntervalHours),
		})
		if store.ViolatesUnique(err, "scanners_name") {
			return ErrScannerNameTaken
		}
		if err != nil {
			return err
		}
		if err := replaceScannerSources(ctx, q, p.Workspace, id, sources); err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: "scanner.changed", Target: id.String(), Outcome: OutcomeSucceeded,
			Detail: map[string]any{
				"name": settings.Name, "environment": settings.Environment, "sources": sources,
			},
		})
	})
}

// replaceScannerSources replaces the scanner's list and cancels requests for
// removed sources.
func replaceScannerSources(
	ctx context.Context, q *db.Queries, workspace, id uuid.UUID, sources []uuid.UUID,
) error {
	if err := q.RemoveScannerSourcesExcept(ctx, db.RemoveScannerSourcesExceptParams{
		ScannerID: id, Keep: sources,
	}); err != nil {
		return err
	}
	if err := q.AddScannerSources(ctx, db.AddScannerSourcesParams{
		WorkspaceID: workspace, ScannerID: id, SourceIds: sources,
	}); err != nil {
		return err
	}
	return q.CloseScanRequestsOfRemovedSources(ctx, id)
}

// RetireScanner revokes a scanner's tokens and cancels its requests. Its scan
// history is kept.
func (s *Service) RetireScanner(ctx context.Context, p Principal, id uuid.UUID) error {
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		rows, err := q.RetireScanner(ctx, id)
		if err != nil {
			return err
		}
		if rows == 0 {
			return ErrNotFound
		}
		_, err = q.RevokeScannerTokens(ctx, pgtype.UUID{Bytes: id, Valid: true})
		if err != nil {
			return err
		}
		if err := cancelScanRequests(ctx, q, id); err != nil {
			return err
		}
		return Record(ctx, q, p, Event{
			Action: "scanner.retired", Target: id.String(), Outcome: OutcomeSucceeded,
		})
	})
}

// ReplaceScannerToken creates a new token for a scanner. Old tokens work for at
// most one more day, so that the pipeline's secret can be updated. With
// revokeEarlier they stop at once, for a token that has leaked.
func (s *Service) ReplaceScannerToken(
	ctx context.Context, p Principal, id uuid.UUID, lifetime time.Duration, revokeEarlier bool,
) (CreatedToken, error) {
	if err := checkScannerCaller(p, lifetime); err != nil {
		return CreatedToken{}, err
	}
	var created CreatedToken
	err := s.inTokenTx(ctx, p, RoleOperator, func(tq tokenQueries) error {
		name, err := lockScanner(ctx, tq.Queries, id)
		if err != nil {
			return err
		}
		if err := endEarlierTokens(ctx, tq.Queries, p, id, revokeEarlier); err != nil {
			return err
		}
		created, err = insertScannerToken(ctx, tq, p, id, scannerTokenRequest(name, lifetime))
		return err
	})
	if err != nil {
		return CreatedToken{}, fmt.Errorf("replace the scanner's token: %w", err)
	}
	return created, nil
}

// endEarlierTokens gives the scanner's tokens at most tokenOverlap more, or
// revokes them and records each one that could still be used.
func endEarlierTokens(
	ctx context.Context, q *db.Queries, p Principal, id uuid.UUID, revoke bool,
) error {
	scanner := pgtype.UUID{Bytes: id, Valid: true}
	if !revoke {
		return q.ShortenScannerTokens(ctx, db.ShortenScannerTokensParams{
			ScannerID: scanner, Until: time.Now().Add(tokenOverlap),
		})
	}
	revoked, err := q.RevokeScannerTokens(ctx, scanner)
	if err != nil {
		return err
	}
	for _, token := range revoked {
		if !token.Usable {
			continue
		}
		if err := Record(ctx, q, p, Event{
			Action: "api_token.revoked", Target: token.ID.String(), Outcome: OutcomeSucceeded,
			Detail: map[string]any{"reason": "stopped at once when the scanner's token was replaced"},
		}); err != nil {
			return err
		}
	}
	return nil
}

// RequestScans asks a scanner to scan sources on its list. If none are named,
// it asks for all of them, except disabled sources and sources past their end
// date. A source that already has a request is not requested again.
func (s *Service) RequestScans(
	ctx context.Context, p Principal, id uuid.UUID, sources []string, override bool,
) error {
	return s.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		if _, err := lockScanner(ctx, q, id); err != nil {
			return err
		}
		chosen, err := scannableSources(ctx, q, id, sources)
		if err != nil {
			return err
		}
		for _, source := range chosen {
			if err := q.OpenScanRequest(ctx, db.OpenScanRequestParams{
				WorkspaceID: p.Workspace, ScannerID: id, SourceID: source,
				RequestedBy: p.Actor(), OverrideDeletionThreshold: override,
			}); err != nil {
				return err
			}
		}
		return Record(ctx, q, p, Event{
			Action: "scanner.scans_requested", Target: id.String(), Outcome: OutcomeSucceeded,
			Detail: map[string]any{"sources": chosen, "override_deletion_threshold": override},
		})
	})
}

// scannableSources is like listedSources, but leaves out sources that are
// disabled or past their end date. If such a source was named, it returns an
// error.
func scannableSources(
	ctx context.Context, q *db.Queries, id uuid.UUID, refs []string,
) ([]uuid.UUID, error) {
	chosen, err := listedSources(ctx, q, id, refs)
	if err != nil {
		return nil, err
	}
	unscannable, err := q.UnscannableSources(ctx, chosen)
	switch {
	case err != nil:
		return nil, err
	case len(unscannable) > 0 && len(refs) > 0 && unscannable[0].Disabled:
		return nil, fmt.Errorf("%w: %s", ErrSourceDisabled, unscannable[0].Name)
	case len(unscannable) > 0 && len(refs) > 0:
		return nil, fmt.Errorf("%w: %s", ErrSourceEnded, unscannable[0].Name)
	}
	return slices.DeleteFunc(chosen, func(source uuid.UUID) bool {
		return slices.ContainsFunc(unscannable, func(row db.UnscannableSourcesRow) bool {
			return row.ID == source
		})
	}), nil
}

// listedSources returns the named sources, or all sources on the scanner's list
// if none are named. A source that is not on the list is an error.
func listedSources(
	ctx context.Context, q *db.Queries, id uuid.UUID, refs []string,
) ([]uuid.UUID, error) {
	listed, err := scannerSourceIDs(ctx, q, id)
	if err != nil || len(refs) == 0 {
		return listed, err
	}
	chosen, err := resolveSources(ctx, q, refs)
	if err != nil {
		return nil, err
	}
	for _, source := range chosen {
		if !slices.Contains(listed, source) {
			return nil, fmt.Errorf("%w: %s", ErrNotOnScannerList, source)
		}
	}
	return chosen, nil
}

func cancelScanRequests(ctx context.Context, q *db.Queries, id uuid.UUID) error {
	return q.CloseScanRequests(ctx, db.CloseScanRequestsParams{
		ScannerID: id, Outcome: pgtype.Text{String: "cancelled", Valid: true},
		SourceIds: []uuid.UUID{},
	})
}

// checkScannerCaller requires a signed-in Operator or Administrator, because a
// scanner token has the Operator role.
func checkScannerCaller(p Principal, lifetime time.Duration) error {
	if err := checkTokenRequest(p, TokenRequest{Lifetime: lifetime}); err != nil {
		return err
	}
	if !p.Role.AtLeast(RoleOperator) {
		return ErrForbidden
	}
	return nil
}

func scannerTokenRequest(name string, lifetime time.Duration) TokenRequest {
	return TokenRequest{Name: "scanner " + name, Lifetime: lifetime}
}

func insertScannerToken(
	ctx context.Context, q tokenQueries, p Principal, id uuid.UUID, request TokenRequest,
) (CreatedToken, error) {
	return insertToken(ctx, q, p, request, tokenGrant{
		role: RoleOperator, scope: ScopeScanner, scanner: id,
	})
}

func lockScanner(ctx context.Context, q *db.Queries, id uuid.UUID) (string, error) {
	row, err := q.LockScanner(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return row.Name, nil
}

func scannerSourceIDs(ctx context.Context, q *db.Queries, id uuid.UUID) ([]uuid.UUID, error) {
	rows, err := q.ScannerSources(ctx, []uuid.UUID{id})
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.SourceID)
	}
	return ids, nil
}

func optionalInt(value *int32) pgtype.Int4 {
	if value == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: *value, Valid: true}
}

func notAllowedJSON(sources []ReportedSource) ([]byte, error) {
	if sources == nil {
		sources = []ReportedSource{}
	}
	return json.Marshal(sources)
}
