package server

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

// GetIdentity implements apiserver.StrictServerInterface.
func (h *handlers) GetIdentity(
	ctx context.Context, request apiserver.GetIdentityRequestObject,
) (apiserver.GetIdentityResponseObject, error) {
	detail := apiserver.IdentityDetail{
		ObjectId: request.Id, Summaries: []apiserver.IdentitySummary{},
		Credentials: []apiserver.HeldCredential{}, Findings: []apiserver.Finding{},
	}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		return identityDetail(ctx, q, &detail)
	})
	if err != nil {
		return nil, err
	}
	return apiserver.GetIdentity200JSONResponse(detail), nil
}

// identityDetail adds the summaries, credentials, access and open findings. An
// object that is not an identity or entry is not found.
func identityDetail(ctx context.Context, q *db.Queries, detail *apiserver.IdentityDetail) error {
	key, err := q.GetObjectKey(ctx, detail.ObjectId)
	if err != nil {
		return fmt.Errorf("find object %s: %w", detail.ObjectId, err)
	}
	detail.Key = key
	rows, err := q.IdentitySummaries(ctx, key)
	if err != nil {
		return fmt.Errorf("summarise identity %s: %w", detail.ObjectId, err)
	}
	if len(rows) == 0 {
		return pgx.ErrNoRows
	}
	summaries := make([]db.ListIdentitiesRow, 0, len(rows))
	sources := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		summaries = append(summaries, db.ListIdentitiesRow(row))
		sources = append(sources, row.SourceID)
	}
	if detail.Summaries, err = toIdentities(summaries); err != nil {
		return err
	}
	keys, err := heldCredentials(ctx, q, key, sources, detail)
	if err != nil {
		return err
	}
	if err := effectiveAccess(ctx, q, detail, summaries); err != nil {
		return err
	}
	return openFindings(ctx, q, append([]string{key}, keys...), detail)
}

// heldCredentials adds the identity's credentials with their last use, and
// returns their keys.
func heldCredentials(
	ctx context.Context, q *db.Queries, holder string, sources []uuid.UUID,
	detail *apiserver.IdentityDetail,
) ([]string, error) {
	rows, err := q.HeldCredentials(ctx, db.HeldCredentialsParams{
		SourceIds: sources, HolderKey: pgtype.Text{String: holder, Valid: true},
	})
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, row.Key)
	}
	used, err := credentialUsage(ctx, q, sources, keys)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		credential := apiserver.HeldCredential{}
		if credential.Record, err = toRecord(row); err != nil {
			return nil, fmt.Errorf("credential %s: %w", row.Key, err)
		}
		if lastUsed, known := used[usageKey{row.SourceID, row.Key}]; known {
			credential.Usage.Known = true
			credential.Usage.LastUsedAt = lastUsed
		}
		detail.Credentials = append(detail.Credentials, credential)
	}
	return keys, nil
}

type usageKey struct {
	source uuid.UUID
	key    string
}

// A nil time means the provider saw no use during its time window.
func credentialUsage(
	ctx context.Context, q *db.Queries, sources []uuid.UUID, keys []string,
) (map[usageKey]*time.Time, error) {
	used := map[usageKey]*time.Time{}
	if len(keys) == 0 {
		return used, nil
	}
	rows, err := q.CredentialUsage(ctx, db.CredentialUsageParams{
		SourceIds: sources, Keys: keys,
	})
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		var lastUsed *time.Time
		if row.LastUsedAt != "" {
			at, err := time.Parse(time.RFC3339Nano, row.LastUsedAt)
			if err != nil {
				return nil, fmt.Errorf("usage of %s: last_used_at %q: %w", row.Key, row.LastUsedAt, err)
			}
			at = at.UTC()
			lastUsed = &at
		}
		used[usageKey{row.SourceID, row.Key}] = lastUsed
	}
	return used, nil
}

func openFindings(
	ctx context.Context, q *db.Queries, keys []string, detail *apiserver.IdentityDetail,
) error {
	rows, err := q.IdentityOpenFindings(ctx, keys)
	if err != nil {
		return err
	}
	for _, row := range rows {
		finding, err := toFinding(db.ListFindingsRow(row))
		if err != nil {
			return err
		}
		detail.Findings = append(detail.Findings, finding)
	}
	return nil
}
