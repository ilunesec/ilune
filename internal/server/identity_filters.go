package server

import (
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/store/db"
)

const (
	// Limits from the API contract.
	maxFilterSources = 100
	maxOwnerKey      = 1024
	maxGrantKey      = 1024
)

func facetParams(p apiserver.ListIdentitiesParams) apiserver.GetIdentityFacetsParams {
	return apiserver.GetIdentityFacetsParams{
		RecordType: p.RecordType, SourceId: p.SourceId, Kind: p.Kind,
		Origin: (*apiserver.GetIdentityFacetsParamsOrigin)(p.Origin),
		Q:      p.Q, Presence: p.Presence, Unverified: p.Unverified, Severity: p.Severity,
		Check: p.Check, OwnerState: p.OwnerState, Owner: p.Owner, Use: p.Use,
		Privileged: p.Privileged, ExpiringBefore: p.ExpiringBefore, Grant: p.Grant,
	}
}

// The generated code does not check the filters, so identityFilter does. By
// default it shows present records of both types.
func identityFilter(p apiserver.GetIdentityFacetsParams) (db.CountIdentitiesParams, error) {
	if err := checkIdentityFilter(p); err != nil {
		return db.CountIdentitiesParams{}, err
	}
	presences := []string{string(apiserver.GetIdentityFacetsParamsPresencePresent)}
	if p.Presence != nil && len(*p.Presence) > 0 {
		presences = *p.Presence
	}
	recordTypes := textList(p.RecordType)
	if recordTypes == nil {
		recordTypes = []string{
			string(apiserver.IdentityRecordTypeIdentity),
			string(apiserver.IdentityRecordTypeSecretEntry),
		}
	}
	return db.CountIdentitiesParams{
		Presences: presences, RecordTypes: recordTypes,
		SourceIds: optionalList(p.SourceId), OnlyUnverified: isTrue(p.Unverified),
		Severities: textList(p.Severity), Checks: textList(p.Check),
		OwnerStates: textList(p.OwnerState), Uses: textList(p.Use),
		Kind: optionalText(p.Kind), Origin: optionalText(p.Origin), Q: optionalText(p.Q),
		Owner:          optionalText(p.Owner),
		Privileged:     isTrue(p.Privileged),
		ExpiringBefore: optionalTime(p.ExpiringBefore),
		GrantKey:       optionalText(p.Grant),
	}, nil
}

func checkIdentityFilter(p apiserver.GetIdentityFacetsParams) error {
	for _, err := range []error{
		checkSearch(p.Q, p.Origin), checkBounds(p),
		checkPresences(p.Presence), checkEach("record_type", p.RecordType),
		checkEach("severity", p.Severity),
		checkEach("check", p.Check), checkEach("owner_state", p.OwnerState),
		checkEach("use", p.Use),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

func checkBounds(p apiserver.GetIdentityFacetsParams) error {
	if p.SourceId != nil && len(*p.SourceId) > maxFilterSources {
		return badRequestError{message: fmt.Sprintf(
			"source_id is repeated more than %d times", maxFilterSources)}
	}
	if p.Grant != nil && (*p.Grant == "" || utf8.RuneCountInString(*p.Grant) > maxGrantKey) {
		return badRequestError{message: fmt.Sprintf(
			"grant must be a grant definition's key of 1 to %d characters", maxGrantKey)}
	}
	return checkPersonKey("owner", p.Owner)
}

func checkPersonKey(name string, key *string) error {
	if key != nil && (*key == "" || utf8.RuneCountInString(*key) > maxOwnerKey) {
		return badRequestError{message: fmt.Sprintf(
			"%s must be a person's key of 1 to %d characters", name, maxOwnerKey)}
	}
	return nil
}

func checkEach[E interface{ Valid() bool }](name string, values *[]E) error {
	if values == nil {
		return nil
	}
	for _, value := range *values {
		if err := checkEnum(name, &value); err != nil {
			return err
		}
	}
	return nil
}

// The generated code has no type for presence, so it is checked here.
func checkPresences(values *[]string) error {
	if values == nil {
		return nil
	}
	present := string(apiserver.GetIdentityFacetsParamsPresencePresent)
	absent := string(apiserver.GetIdentityFacetsParamsPresenceAbsent)
	for _, value := range *values {
		if value != present && value != absent {
			return badRequestError{message: "presence must be present or absent"}
		}
	}
	return nil
}

func isTrue(b *bool) bool { return b != nil && *b }

// An empty list is nil, which means no filter.
func textList[T ~string](values *[]T) []string {
	if values == nil || len(*values) == 0 {
		return nil
	}
	list := make([]string, 0, len(*values))
	for _, value := range *values {
		list = append(list, string(value))
	}
	return list
}

func optionalList(values *[]uuid.UUID) []uuid.UUID {
	if values == nil || len(*values) == 0 {
		return nil
	}
	return *values
}

func optionalFirstSeen(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	at := value.Time.UTC()
	return &at
}
