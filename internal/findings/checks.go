package findings

import (
	"bytes"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// credentialFindings checks each credential and secret entry that is present,
// as of its unit's reference time.
func (s *state) credentialFindings() []finding {
	var found []finding
	for _, c := range s.credentials {
		ref, ok := s.refs[unitOfRecord(c)]
		if !ok {
			continue
		}
		if check := expiryCheck(c, ref.at); check != "" {
			found = append(found, newFinding(check, c, map[string]any{"expiry": c.Expiry}))
		}
		if isResourceKey(c) {
			found = append(found, resourceKeyFindings(c, ref.at)...)
		}
		if c.RecordType == string(record.TypeSecretEntry) {
			found = append(found, entryFindings(c)...)
		}
	}
	return found
}

// resourceKeyFindings checks whether a resource's key, such as a storage
// account key, is due for rotation.
func resourceKeyFindings(c db.FindingRecordsRow, at time.Time) []finding {
	if created, ok := parseTime(c.CreatedAt); ok && created.Before(at.Add(-RotationPeriod)) {
		return []finding{newFinding(KeyNotRotated, c, map[string]any{"created_at": c.CreatedAt})}
	}
	return nil
}

// expiryCheck returns the expiry check that matches the credential, or "". An
// unknown expiry matches none.
func expiryCheck(c db.FindingRecordsRow, at time.Time) string {
	if c.Expiry == record.ExpiryNone {
		if isSecret(c) {
			return SecretNoExpiry
		}
		return ""
	}
	expiry, ok := parseTime(c.Expiry)
	switch {
	case !ok:
		return ""
	case expiry.Before(at):
		return CredentialExpired
	case expiry.Before(at.Add(ExpiringWindow)):
		return CredentialExpiring
	default:
		return ""
	}
}

// isSecret reports whether the record is a secret, such as an application's
// client secret. Keys and certificates do not count, so having no end date is
// not a finding for them.
func isSecret(c db.FindingRecordsRow) bool {
	if c.RecordType == string(record.TypeSecretEntry) {
		return c.EntryClass == string(record.ClassSecret)
	}
	return c.Kind == string(record.CredentialSecret)
}

func isResourceKey(c db.FindingRecordsRow) bool {
	return c.RecordType == string(record.TypeCredential) &&
		c.Kind == string(record.CredentialKey) && c.HolderKind == string(record.RefResource)
}

func (s *state) identityFindings() []finding {
	var found []finding
	for _, identity := range s.identities {
		ref, ok := s.refs[unitOfRecord(identity)]
		if !ok {
			continue
		}
		grants := s.privilegedGrants(identity)
		if usage, stale := s.stale(identity, ref.at); stale {
			detail := map[string]any{"last_used_at": usage.LastUsedAt, "window": usage.UsageWindow}
			found = append(found, newFinding(Stale, identity, detail, usage))
			if len(grants) > 0 {
				found = append(found, newFinding(PrivilegedStale, identity, detail,
					append([]db.FindingRecordsRow{usage}, grants...)...))
			}
		}
		if identity.Origin == string(record.OriginThirdParty) && len(grants) > 0 {
			found = append(found, newFinding(ExternalPrivileged, identity, nil, grants...))
		}
		found = append(found, sasPolicyFindings(identity)...)
		found = append(found, s.ownership(identity)...)
	}
	return found
}

// sasPolicyFindings reports a storage account that allows shared keys but sets
// no limit on how long its SAS tokens last.
func sasPolicyFindings(identity db.FindingRecordsRow) []finding {
	if identity.AllowSharedKeyAccess == "true" && identity.SasExpirationPeriod == "" {
		return []finding{newFinding(SASNoExpiryPolicy, identity, nil)}
	}
	return nil
}

// privilegedGrants returns the identity's privileged grants from every source.
// A grant only counts if its unit has been read completely at least once in
// that source.
func (s *state) privilegedGrants(identity db.FindingRecordsRow) []db.FindingRecordsRow {
	var grants []db.FindingRecordsRow
	for _, grant := range s.grants[identity.Key] {
		if _, ok := s.refs[unitOfRecord(grant)]; ok {
			grants = append(grants, grant)
		}
	}
	return grants
}

// stale reports whether the identity has at least one usage record that counts,
// and none of them shows use during StalePeriod. A record counts if its unit
// has been complete. A source that cannot tell also keeps the identity from
// being stale. usage is the record with the latest use, so that the finding
// always shows the same evidence.
func (s *state) stale(identity db.FindingRecordsRow, at time.Time) (db.FindingRecordsRow, bool) {
	var latest db.FindingRecordsRow
	stale := false
	for _, usage := range s.usage[identity.Key] {
		usageRef, ok := s.refs[unitOfRecord(usage)]
		if !ok {
			continue
		}
		if !unused(identity, usage, earlier(at, usageRef.at)) {
			return usage, false
		}
		if !stale || usedLater(usage, latest) {
			latest, stale = usage, true
		}
	}
	return latest, stale
}

// usedLater reports whether a has a later last use than b. A record without one
// comes last. A tie goes to the lower source ID.
func usedLater(a, b db.FindingRecordsRow) bool {
	timeA, okA := parseTime(a.LastUsedAt)
	timeB, okB := parseTime(b.LastUsedAt)
	switch {
	case okA != okB:
		return okA
	case okA && !timeA.Equal(timeB):
		return timeA.After(timeB)
	}
	return bytes.Compare(a.SourceID[:], b.SourceID[:]) < 0
}

// unused reports whether a usage record shows no use during StalePeriod. An
// empty last use only counts if the window is the identity's whole life and the
// identity is older than StalePeriod. Otherwise the use is unknown, which is
// never stale.
func unused(identity, usage db.FindingRecordsRow, at time.Time) bool {
	cutoff := at.Add(-StalePeriod)
	if lastUsed, ok := parseTime(usage.LastUsedAt); ok {
		return lastUsed.Before(cutoff)
	}
	if usage.LastUsedAt != "" || !strings.HasSuffix(usage.UsageWindow, "_lifetime") {
		return false
	}
	created, ok := parseTime(identity.CreatedAt)
	return ok && created.Before(cutoff)
}

func (s *state) ownership(identity db.FindingRecordsRow) []finding {
	kind, ok := s.meta.UnitKindOf(record.Unit(identity.Unit))
	if !ok || !kind.Emits(record.RelOwnedBy) {
		return nil
	}
	every := s.owners[identity.Key]
	present := slices.DeleteFunc(slices.Clone(every), func(r db.FindingRecordsRow) bool {
		return r.Presence != "present"
	})
	manual := s.manual[identity.ObjectID]
	switch {
	case len(present) > 0 || len(manual) > 0:
		return s.ownersDisabled(identity, present, manual)
	case len(every) == 0:
		return []finding{newFinding(NoOwner, identity, nil)}
	default:
		return []finding{newFinding(OwnerGone, identity, nil, every...)}
	}
}

// ownersDisabled reports an identity that has at least one human owner, where
// all of them are disabled or deleted. Owners assigned by hand count too.
func (s *state) ownersDisabled(
	identity db.FindingRecordsRow, present []db.FindingRecordsRow, manual []string,
) []finding {
	var humans []db.FindingRecordsRow
	var gone []string
	for _, owner := range present {
		if owner.ToKind != string(record.RefHuman) {
			continue
		}
		humans = append(humans, owner)
		if !leftAccount(owner.ToState) {
			return nil
		}
		gone = append(gone, owner.ToKey.String)
	}
	for _, key := range manual {
		if !leftAccount(s.ownerStates[key]) {
			return nil
		}
		gone = append(gone, key)
	}
	if len(gone) == 0 {
		return nil
	}
	return []finding{newFinding(OwnerDisabled, identity, map[string]any{"owners": gone},
		humans...)}
}

func leftAccount(state string) bool {
	return state == string(record.AccountDisabled) || state == string(record.AccountDeleted)
}

func parseTime(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, value)
	return t, err == nil
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
