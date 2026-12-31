package server

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// originOf returns where a scan came from: what Ilune saw and what the scanner
// reported. It is nil if neither is known.
func originOf(seen client, reported *record.ScanOrigin) *apiserver.RunOrigin {
	var origin apiserver.RunOrigin
	if seen.Address.IsValid() || seen.Agent != "" {
		origin.Seen = &apiserver.RunSeen{Client: optional(seen.Agent)}
		if seen.Address.IsValid() {
			origin.Seen.Address = optional(seen.Address.String())
		}
	}
	if reported != nil && *reported != (record.ScanOrigin{}) {
		origin.Reported = &apiserver.RunReported{
			Host: optional(reported.Hostname), CiJobUrl: optional(reported.CIJobURL),
		}
	}
	if origin.Seen == nil && origin.Reported == nil {
		return nil
	}
	return &origin
}

func runOrigin(row db.ScanRun) *apiserver.RunOrigin {
	seen := client{Agent: row.ClientAgent.String}
	if row.ClientAddress != nil {
		seen.Address = *row.ClientAddress
	}
	return originOf(seen, &record.ScanOrigin{
		Hostname: row.ReportedHost.String, CIJobURL: row.ReportedCiJobUrl.String,
	})
}

func optional(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

// nameActors adds the name of the person or token that started each run, and
// the scanner of a scanner's token. A revoked or expired token keeps both. There
// is no name for the control plane, or for a person who was removed or never
// gave one.
func nameActors(ctx context.Context, q *db.Queries, runs []apiserver.Run) error {
	tokens, users := actorsOf(runs)
	names, scanners, err := namedTokens(ctx, q, tokens)
	if err != nil {
		return err
	}
	if err := addUserNames(ctx, q, users, names); err != nil {
		return err
	}
	for i := range runs {
		if name, ok := names[runs[i].Actor]; ok {
			runs[i].ActorName = &name
		}
		if scanner, ok := scanners[runs[i].Actor]; ok {
			runs[i].ScannerId = &scanner
		}
	}
	return nil
}

func actorsOf(runs []apiserver.Run) ([]uuid.UUID, db.UserNamesParams) {
	var tokens []uuid.UUID
	var users db.UserNamesParams
	for _, run := range runs {
		actor, ok := access.ParseActor(run.Actor)
		switch {
		case !ok:
		case actor.Kind == access.KindAPIToken:
			tokens = append(tokens, actor.TokenID)
		case actor.Kind == access.KindUser:
			users.Issuers = append(users.Issuers, actor.Issuer)
			users.Subjects = append(users.Subjects, actor.Subject)
		}
	}
	return tokens, users
}

// namedTokens returns the names of the tokens, and the scanners of those that
// are a scanner's, both by actor.
func namedTokens(
	ctx context.Context, q *db.Queries, ids []uuid.UUID,
) (map[string]string, map[string]uuid.UUID, error) {
	names, scanners := map[string]string{}, map[string]uuid.UUID{}
	if len(ids) == 0 {
		return names, scanners, nil
	}
	rows, err := q.TokenNames(ctx, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("name the runs' API tokens: %w", err)
	}
	for _, row := range rows {
		actor := access.Principal{Kind: access.KindAPIToken, TokenID: row.ID}.Actor()
		names[actor] = row.Name
		if row.ScannerID.Valid {
			scanners[actor] = row.ScannerID.Bytes
		}
	}
	return names, scanners, nil
}

func addUserNames(
	ctx context.Context, q *db.Queries, users db.UserNamesParams, names map[string]string,
) error {
	if len(users.Issuers) == 0 {
		return nil
	}
	rows, err := q.UserNames(ctx, users)
	if err != nil {
		return fmt.Errorf("name the runs' users: %w", err)
	}
	for _, row := range rows {
		user := access.Principal{Kind: access.KindUser, Issuer: row.Issuer, Subject: row.Subject}
		names[user.Actor()] = row.Name
	}
	return nil
}
