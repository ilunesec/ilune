package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

// entryContent is what Ilune needs from a secret-store entry to work out who can
// access it. EarlierAccessScopes are scopes kept from an earlier read, because
// the latest scan could not read the inherited access.
type entryContent struct {
	Class                 string   `json:"class"`
	AccessScopes          []string `json:"access_scopes"`
	InheritedAccessUnread bool     `json:"inherited_access_unread"`
	EarlierAccessScopes   []string `json:"earlier_access_scopes"`
}

// effectiveAccess adds who can access a secret-store entry.
//
//   - An identity gets nothing.
//   - An entry that no source records any more gets an empty list.
//   - An entry without access scopes or a class gets nothing, because Ilune
//     does not know which grants apply. An empty list would say that
//     nobody has access.
//
// All sources of an entry name the same store, so one record is enough. See
// decidingEntry.
func effectiveAccess(
	ctx context.Context, q *db.Queries, detail *apiserver.IdentityDetail,
	rows []db.ListIdentitiesRow,
) error {
	row, rank := decidingEntry(rows)
	switch rank {
	case rankNone:
		return nil
	case rankAbsent:
		detail.EffectiveAccess = &[]apiserver.EntryAccess{}
		return nil
	case rankPresent, rankScopedUnread, rankScoped:
	}
	var entry entryContent
	if err := json.Unmarshal(row.Content, &entry); err != nil {
		return fmt.Errorf("effective access of %s: %w", row.Key, err)
	}
	if rank == rankPresent || entry.Class == "" {
		return nil
	}
	access, err := accessOf(ctx, q, entry)
	if err != nil {
		return fmt.Errorf("effective access of %s: %w", row.Key, err)
	}
	detail.EffectiveAccess = &access
	earlier := append([]string{}, entry.EarlierAccessScopes...)
	detail.InheritedAccessUnread = &entry.InheritedAccessUnread
	detail.EarlierAccessScopes = &earlier
	return nil
}

// entryRank says how reliable a record is for working out access. Higher is
// better.
type entryRank int

const (
	rankNone entryRank = iota
	rankAbsent
	rankPresent
	// rankScopedUnread lists its scopes, but the last scan could not read the
	// access inherited from above the store.
	rankScopedUnread
	// rankScoped lists its scopes and the last scan read all of them.
	rankScoped
)

// decidingEntry picks the record that decides the access: the one with the
// highest rank, then the one seen last. Sources can disagree until each has
// scanned the store again.
func decidingEntry(rows []db.ListIdentitiesRow) (db.ListIdentitiesRow, entryRank) {
	best, bestRank := db.ListIdentitiesRow{}, rankNone
	for _, row := range rows {
		if row.RecordType != string(apiserver.IdentityRecordTypeSecretEntry) {
			continue
		}
		rank := rankOf(row)
		if rank > bestRank || (rank == bestRank && row.LastSeenAt.After(best.LastSeenAt)) {
			best, bestRank = row, rank
		}
	}
	return best, bestRank
}

func rankOf(row db.ListIdentitiesRow) entryRank {
	if row.Presence != string(apiserver.IdentitySummaryPresencePresent) {
		return rankAbsent
	}
	var entry entryContent
	if json.Unmarshal(row.Content, &entry) != nil || len(entry.AccessScopes) == 0 {
		return rankPresent
	}
	if entry.InheritedAccessUnread {
		return rankScopedUnread
	}
	return rankScoped
}

// accessOf returns the grants that give access to an entry. They are on one of
// its scopes and cover its class. The connector decides both, so Ilune has no
// rules of its own for any store. A grant on a scope from an earlier read is
// marked as such.
func accessOf(
	ctx context.Context, q *db.Queries, entry entryContent,
) ([]apiserver.EntryAccess, error) {
	effectiveAccess := []apiserver.EntryAccess{}
	// There can be thousands of scopes and grants, so use a set.
	earlierScopes := make(map[string]bool, len(entry.EarlierAccessScopes))
	for _, scope := range entry.EarlierAccessScopes {
		earlierScopes[scope] = true
	}
	rows, err := q.EntryAccessGrants(ctx, db.EntryAccessGrantsParams{
		Scopes: entry.AccessScopes, Class: entry.Class,
	})
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		access, err := toEntryAccess(row)
		if err != nil {
			return nil, err
		}
		earlier := earlierScopes[row.Inventory.ToKey.String]
		access.EarlierRead = &earlier
		effectiveAccess = append(effectiveAccess, access)
	}
	return effectiveAccess, nil
}

func toEntryAccess(row db.EntryAccessGrantsRow) (apiserver.EntryAccess, error) {
	record, err := toRecord(row.Inventory)
	if err != nil {
		return apiserver.EntryAccess{}, fmt.Errorf("grant %s: %w", row.Inventory.Key, err)
	}
	var grant struct {
		From apiserver.Ref `json:"from"`
	}
	if err := json.Unmarshal(row.Inventory.Content, &grant); err != nil {
		return apiserver.EntryAccess{}, fmt.Errorf("grant %s: %w", row.Inventory.Key, err)
	}
	access := apiserver.EntryAccess{Grant: record}
	access.Grantee.Key = row.Inventory.FromKey.String
	if row.GranteeObjectID.Valid {
		id := uuid.UUID(row.GranteeObjectID.Bytes)
		access.Grantee.ObjectId = &id
	}
	access.Grantee.Kind = optional(row.GranteeKind)
	access.Grantee.DisplayName = optional(row.GranteeName)
	if access.Grantee.DisplayName == nil {
		access.Grantee.DisplayName = grant.From.DisplayName
	}
	return access, nil
}
