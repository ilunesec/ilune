package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/findings"
	"github.com/ilunesec/ilune/internal/store/db"
)

const maxIdentitiesPage = 500

// identityCursor marks where a page ends. It holds the sort order and the
// values of the last row.
type identityCursor struct {
	Sort       string    `json:"s"`
	Descending bool      `json:"d"`
	Bucket     int32     `json:"b"`
	SortKey    string    `json:"v"`
	Name       string    `json:"n"`
	Key        string    `json:"k"`
	Source     uuid.UUID `json:"c"`
}

// identityOrder returns the sort and whether it is descending. "attention" and
// "last use" are descending by default.
func identityOrder(params apiserver.ListIdentitiesParams) (string, bool, error) {
	sort := apiserver.ListIdentitiesParamsSortAttention
	if params.Sort != nil {
		sort = *params.Sort
	}
	if err := cmp.Or(checkEnum("sort", &sort), checkEnum("order", params.Order)); err != nil {
		return "", false, err
	}
	descending := sort == apiserver.ListIdentitiesParamsSortAttention ||
		sort == apiserver.ListIdentitiesParamsSortLastUsed
	if params.Order != nil {
		descending = *params.Order == apiserver.Desc
	}
	return string(sort), descending, nil
}

// A cursor only works with the sort order that it was made for.
func identityAfter(value *string, sort string, descending bool) (identityCursor, error) {
	after, err := decodeCursor[identityCursor](value)
	if err != nil {
		return identityCursor{}, err
	}
	if after.Sort != "" && (after.Sort != sort || after.Descending != descending) {
		return identityCursor{}, badRequestError{
			message: "after belongs to a page with another sort or order",
		}
	}
	return after, nil
}

// ListIdentities implements apiserver.StrictServerInterface.
func (h *handlers) ListIdentities(
	ctx context.Context, request apiserver.ListIdentitiesRequestObject,
) (apiserver.ListIdentitiesResponseObject, error) {
	params := request.Params
	limit, err := pageSize(params.Limit, maxIdentitiesPage)
	if err != nil {
		return nil, err
	}
	filter, err := identityFilter(facetParams(params))
	if err != nil {
		return nil, err
	}
	sort, descending, err := identityOrder(params)
	if err != nil {
		return nil, err
	}
	after, err := identityAfter(params.After, sort, descending)
	if err != nil {
		return nil, err
	}
	query := identityQuery{
		filter: filter, sort: sort, descending: descending, after: after, limit: limit,
		total: isTrue(params.IncludeTotal),
	}
	page := apiserver.ListIdentities200JSONResponse{Identities: []apiserver.IdentitySummary{}}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		return identityPage(ctx, q, query, (*apiserver.IdentityPage)(&page))
	})
	return page, err
}

type identityQuery struct {
	filter     db.CountIdentitiesParams
	sort       string
	descending bool
	after      identityCursor
	limit      int
	total      bool
}

func (query identityQuery) listParams() db.ListIdentitiesParams {
	f, a := query.filter, query.after
	return db.ListIdentitiesParams{
		Sort: query.sort, Presences: f.Presences, RecordTypes: f.RecordTypes,
		SourceIds: f.SourceIds, OnlyUnverified: f.OnlyUnverified,
		Severities: f.Severities, Checks: f.Checks,
		OwnerStates: f.OwnerStates, Uses: f.Uses, Kind: f.Kind, Origin: f.Origin, Q: f.Q,
		Owner: f.Owner, Privileged: f.Privileged, ExpiringBefore: f.ExpiringBefore,
		GrantKey: f.GrantKey,
		HasAfter: a.Sort != "", AfterBucket: a.Bucket, Descending: query.descending,
		AfterSortKey: a.SortKey, AfterName: a.Name, AfterKey: a.Key,
		AfterSource: a.Source, PageSize: fetchSize(query.limit),
	}
}

func identityPage(
	ctx context.Context, q *db.Queries, query identityQuery, page *apiserver.IdentityPage,
) error {
	rows, err := q.ListIdentities(ctx, query.listParams())
	if err != nil {
		return err
	}
	rows, more := trimPage(rows, query.limit)
	if page.Identities, err = toIdentities(rows); err != nil {
		return err
	}
	if more {
		last := rows[len(rows)-1]
		next, err := encodeCursor(identityCursor{
			Sort: query.sort, Descending: query.descending, Bucket: last.Bucket,
			SortKey: last.SortKey, Name: last.SortName, Key: last.Key,
			Source: last.SourceID,
		})
		if err != nil {
			return err
		}
		page.NextAfter = &next
	}
	if !query.total {
		return nil
	}
	total, err := q.CountIdentities(ctx, query.filter)
	if err != nil {
		return err
	}
	page.Total = &total
	return nil
}

// GetIdentityFacets implements apiserver.StrictServerInterface.
func (h *handlers) GetIdentityFacets(
	ctx context.Context, request apiserver.GetIdentityFacetsRequestObject,
) (apiserver.GetIdentityFacetsResponseObject, error) {
	filter, err := identityFilter(request.Params)
	if err != nil {
		return nil, err
	}
	facets := apiserver.GetIdentityFacets200JSONResponse{
		RecordType: map[string]int64{}, SourceId: map[string]int64{},
		Presence: map[string]int64{},
		Severity: map[string]int64{}, Check: map[string]int64{},
		OwnerState: map[string]int64{}, Use: map[string]int64{},
	}
	err = h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.IdentityFacets(ctx, db.IdentityFacetsParams(filter))
		if err != nil {
			return err
		}
		return addFacets((*apiserver.IdentityFacets)(&facets), rows)
	})
	return facets, err
}

func addFacets(facets *apiserver.IdentityFacets, rows []db.IdentityFacetsRow) error {
	groups := map[string]map[string]int64{
		"record_type": facets.RecordType, "source_id": facets.SourceId,
		"presence": facets.Presence, "severity": facets.Severity, "check": facets.Check,
		"owner_state": facets.OwnerState, "use": facets.Use,
	}
	for _, row := range rows {
		switch row.Facet {
		case "total":
			facets.Total = row.Identities
		case "unverified":
			facets.Unverified = row.Identities
		default:
			group, ok := groups[row.Facet]
			if !ok {
				return fmt.Errorf("identity facets: unknown group %q", row.Facet)
			}
			group[row.Value] = row.Identities
		}
	}
	return nil
}

// The fields of an identity or secret-store entry that the list shows.
type identityContent struct {
	Category    string                      `json:"category"`
	DisplayName string                      `json:"display_name"`
	Origin      string                      `json:"origin"`
	Agent       bool                        `json:"agent"`
	Store       apiserver.Ref               `json:"store"`
	Expiry      string                      `json:"expiry"`
	State       string                      `json:"state"`
	Class       *apiserver.EntryFactsClass  `json:"class"`
	KeyInfo     *apiserver.EntryKey         `json:"key_info"`
	Certificate *apiserver.EntryCertificate `json:"certificate"`
}

// A secret-store entry has no category or origin of its own.
const (
	entryCategory = "secret_entry"
	entryOrigin   = "unknown"
)

func toIdentities(rows []db.ListIdentitiesRow) ([]apiserver.IdentitySummary, error) {
	identities := make([]apiserver.IdentitySummary, 0, len(rows))
	for _, row := range rows {
		identity, err := toIdentity(row)
		if err != nil {
			return nil, fmt.Errorf("identity %s: %w", row.Key, err)
		}
		identities = append(identities, identity)
	}
	return identities, nil
}

func toIdentity(row db.ListIdentitiesRow) (apiserver.IdentitySummary, error) {
	var content identityContent
	if err := json.Unmarshal(row.Content, &content); err != nil {
		return apiserver.IdentitySummary{}, err
	}
	identity := apiserver.IdentitySummary{
		ObjectId: row.ObjectID, SourceId: row.SourceID,
		RecordType: apiserver.IdentityRecordType(row.RecordType), Key: row.Key, Kind: row.Kind,
		Category: content.Category, DisplayName: content.DisplayName, Origin: content.Origin,
		Agent: content.Agent, Presence: apiserver.IdentitySummaryPresence(row.Presence),
		Unverified: row.Unverified, FirstSeenAt: optionalFirstSeen(row.FirstSeenAt),
		LastSeenAt: row.LastSeenAt, Owners: []apiserver.OwnerRef{},
		OwnerState: apiserver.IdentityOwnerState(row.OwnerState),
		Use:        apiserver.IdentityUse(row.UseState),
	}
	if identity.RecordType == apiserver.IdentityRecordTypeSecretEntry {
		identity.Category, identity.Origin = entryCategory, entryOrigin
		identity.Entry = &apiserver.EntryFacts{
			Store: content.Store, Expiry: content.Expiry,
			State: apiserver.EntryFactsState(content.State),
			Class: content.Class, KeyInfo: content.KeyInfo, Certificate: content.Certificate,
		}
	}
	identity.Issues.Severity = apiserver.IdentitySeverity(row.Severity)
	identity.Issues.Count = int(row.IssueCount)
	identity.Issues.New = int(row.NewIssueCount)
	identity.Issues.Checks = worstFirst(row.Checks)
	if err := json.Unmarshal(row.Owners, &identity.Owners); err != nil {
		return apiserver.IdentitySummary{}, err
	}
	identity.Credentials.Count = int(row.CredentialCount)
	if expiry, ok := row.NearestExpiry.(time.Time); ok {
		expiry = expiry.UTC()
		identity.Credentials.NearestExpiry = &expiry
	}
	identity.Grants.Count = int(row.GrantCount)
	identity.Grants.Privileged = int(row.PrivilegedCount)
	if row.Usage != nil {
		var usage struct {
			LastUsedAt *time.Time `json:"last_used_at"`
		}
		if err := json.Unmarshal(row.Usage, &usage); err != nil {
			return apiserver.IdentitySummary{}, err
		}
		identity.Usage.Known = true
		identity.Usage.LastUsedAt = usage.LastUsedAt
	}
	return identity, nil
}

// worstFirst sorts by severity, then name, so that the first one is the most
// important.
func worstFirst(checks []string) []apiserver.CheckId {
	ordered := make([]apiserver.CheckId, 0, len(checks))
	for _, check := range checks {
		ordered = append(ordered, apiserver.CheckId(check))
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	slices.SortFunc(ordered, func(a, b apiserver.CheckId) int {
		return cmp.Or(cmp.Compare(rank[findings.Severity[string(a)]],
			rank[findings.Severity[string(b)]]), cmp.Compare(a, b))
	})
	return ordered
}

// SummariseIdentities implements apiserver.StrictServerInterface.
func (h *handlers) SummariseIdentities(
	ctx context.Context, request apiserver.SummariseIdentitiesRequestObject,
) (apiserver.SummariseIdentitiesResponseObject, error) {
	counts := apiserver.SummariseIdentities200JSONResponse{
		ByKind: map[string]int64{}, ByOrigin: map[string]int64{},
	}
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		rows, err := q.SummariseIdentities(ctx, optionalUUID(request.Params.SourceId))
		if err != nil {
			return err
		}
		for _, row := range rows {
			counts.Total += row.Identities
			counts.ByKind[row.Kind] += row.Identities
			counts.ByOrigin[row.Origin] += row.Identities
			if row.Unverified {
				counts.Unverified += row.Identities
			}
		}
		return nil
	})
	return counts, err
}
