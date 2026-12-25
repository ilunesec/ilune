package server

import (
	"context"
	"fmt"
	"time"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

// The platform creates and rotates the credentials of these identity kinds, so
// a source has none to report. Such an identity without a credential is not
// missing one.
var platformManagedKinds = []string{"entra.managed_identity"}

// topOwners is how many owners the breakdown lists.
const topOwners = 10

// GetIdentityBreakdown implements apiserver.StrictServerInterface.
func (h *handlers) GetIdentityBreakdown(
	ctx context.Context, _ apiserver.GetIdentityBreakdownRequestObject,
) (apiserver.GetIdentityBreakdownResponseObject, error) {
	var breakdown apiserver.GetIdentityBreakdown200JSONResponse
	now := time.Now().UTC()
	err := h.inWorkspace(ctx, func(q *db.Queries) error {
		auth, err := q.IdentityAuthentication(ctx, platformManagedKinds)
		if err != nil {
			return fmt.Errorf("count identities by how they sign in: %w", err)
		}
		breakdown.Authentication = apiserver.AuthenticationCounts{
			StoredOnly: auth.StoredOnly, StoredAndFederated: auth.StoredAndFederated,
			FederatedOnly: auth.FederatedOnly, PlatformManaged: auth.PlatformManaged,
			NoneRecorded: auth.NoneRecorded, Unverified: auth.Unverified,
		}
		ages, err := q.RecordAges(ctx, now)
		if err != nil {
			return fmt.Errorf("count identities and credentials by age at %s: %w",
				now.Format(time.RFC3339), err)
		}
		breakdown.IdentityAge, breakdown.CredentialAge = agesOf(ages)
		breakdown.TopOwners, err = rankOwners(ctx, q)
		return err
	})
	return breakdown, err
}

// agesOf sorts the counts by age into identities and credentials.
func agesOf(rows []db.RecordAgesRow) (apiserver.IdentityAgeCounts, apiserver.CredentialAgeCounts) {
	var identities apiserver.IdentityAgeCounts
	var credentials apiserver.CredentialAgeCounts
	for _, row := range rows {
		switch row.RecordType {
		case "identity":
			identities = apiserver.IdentityAgeCounts{
				Under90Days: row.Under90Days, From90DaysTo1Year: row.Under1Year,
				From1To3Years: row.Under3Years, Over3Years: row.Older,
				Unknown: row.Unknown, Unverified: row.Unverified,
			}
		case "credential":
			credentials = apiserver.CredentialAgeCounts{
				Under90Days: row.Under90Days, From90DaysTo1Year: row.Under1Year,
				Over1Year: row.Under3Years + row.Older, Unknown: row.Unknown,
				Unverified: row.Unverified,
			}
		}
	}
	return identities, credentials
}

// rankOwners returns the people who own the most identities that are present,
// counted as in GET /people.
func rankOwners(ctx context.Context, q *db.Queries) ([]apiserver.Person, error) {
	rows, err := q.TopOwners(ctx, topOwners)
	if err != nil {
		return nil, fmt.Errorf("rank the top %d owners: %w", topOwners, err)
	}
	people := make([]db.ListPeopleRow, 0, len(rows))
	for _, row := range rows {
		people = append(people, db.ListPeopleRow(row))
	}
	ranked, err := withCounts(ctx, q, people)
	return []apiserver.Person(ranked), err
}
