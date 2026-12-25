package server_test

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

const breakdownPath = "/api/v1/identities/breakdown"

// daysAgo returns a time that many days ago. The breakdown measures age from
// now.
func daysAgo(days int) *time.Time {
	at := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	return &at
}

// createdIdentity returns identity n of kind. A nil created means no creation
// time.
func createdIdentity(n int, kind string, created *time.Time) record.Line {
	identity, _ := app(n, fmt.Sprintf("app %d", n)).(record.Identity)
	identity.Kind, identity.CreatedAt = kind, created
	return identity
}

// undatedIdentity is identity n with no creation time, but an attribute that would
// date a credential.
func undatedIdentity(n int) record.Line {
	identity, _ := createdIdentity(n, "fake.app", nil).(record.Identity)
	identity.Attributes = map[string]any{"valid_from": daysAgo(10).Format(time.RFC3339)}
	return identity
}

// createdSecret is secret n, held by identity holder, created at created.
func createdSecret(n, holder int, created *time.Time) record.Line {
	secret, _ := secretHeldBy(n, holder, record.ExpiryNone).(record.Credential)
	secret.CreatedAt = created
	return secret
}

// validFrom is secret n, held by identity holder, with no creation time but the
// time it became valid, as Microsoft Entra ID reports its secrets.
func validFrom(n, holder int, valid *time.Time) record.Line {
	secret, _ := secretHeldBy(n, holder, record.ExpiryNone).(record.Credential)
	secret.Attributes = map[string]any{"valid_from": valid.Format(time.RFC3339)}
	return secret
}

// notADate is secret n with a valid_from that is not a real date. A connector
// can put any string in an attribute.
func notADate(n, holder int) record.Line {
	secret, _ := secretHeldBy(n, holder, record.ExpiryNone).(record.Credential)
	secret.Attributes = map[string]any{"valid_from": "2026-02-31T00:00:00Z"}
	return secret
}

// federated records that identity n accepts an outside provider's tokens.
func federated(n int) record.Line {
	return record.Relationship{
		Type: record.TypeRelationship, Key: fmt.Sprintf("fake:fic-%d", n), Unit: unitApps,
		Rel: record.RelFederatedWith, From: record.Ref{Key: fmt.Sprintf("fake:%d", n)},
		To: record.Ref{Key: "fake:subject", RefKind: record.RefExternalSubject},
	}
}

// counts reads one group of the breakdown as numbers by name.
func counts(t *testing.T, res response, group string) map[string]float64 {
	t.Helper()
	values, ok := res.body[group].(map[string]any)
	if !ok {
		t.Fatalf("no %s in %s", group, res.raw)
	}
	numbers := map[string]float64{}
	for name, value := range values {
		numbers[name], _ = value.(float64)
	}
	return numbers
}

const managed = "entra.managed_identity"

// breakdownEstate is one identity per way of signing in, with known and
// unknown creation times:
//   - 1: a secret 10 days old; created 10 days ago. Stored only.
//   - 2: a secret 200 days old and a federation; created 200 days ago. Both.
//   - 3: a federation only; created 500 days ago.
//   - 4: a managed identity with nothing; created 2,000 days ago. Platform-managed.
//   - 5: a managed identity holding a secret 2,000 days old; created 2,000 days ago.
//   - 6: nothing recorded; no creation time, and a valid_from attribute, which dates only
//     credentials. It holds no secret; secret 7, with no creation time, is held by 1.
//   - 8: a secret 500 days old, held by 1.
//   - 9: a secret with no creation time that became valid 200 days ago, held by 1.
//   - 10: a secret whose valid_from is no real time, held by 1.
func breakdownEstate() []record.Line {
	return []record.Line{
		createdIdentity(1, "fake.app", daysAgo(10)), createdSecret(1, 1, daysAgo(10)),
		createdIdentity(2, "fake.app", daysAgo(200)), createdSecret(2, 2, daysAgo(200)),
		federated(2),
		createdIdentity(3, "fake.app", daysAgo(500)), federated(3),
		createdIdentity(4, managed, daysAgo(2000)),
		createdIdentity(5, managed, daysAgo(2000)), createdSecret(5, 5, daysAgo(2000)),
		undatedIdentity(6),
		createdSecret(7, 1, nil), createdSecret(8, 1, daysAgo(500)),
		validFrom(9, 1, daysAgo(200)), notADate(10, 1),
	}
}

func TestBreakdownCountsHowIdentitiesSignIn(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream(breakdownEstate(), record.StatusComplete, "tenant-1"), http.StatusCreated)
	got := counts(t, f.get(breakdownPath), "authentication")
	want := map[string]float64{
		"stored_only": 2, "stored_and_federated": 1, "federated_only": 1,
		"platform_managed": 1, "none_recorded": 1, "unverified": 0,
	}
	if !maps.Equal(got, want) {
		t.Errorf("authentication = %v, want %v", got, want)
	}
}

func TestBreakdownAgesKeepUnknownApart(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream(breakdownEstate(), record.StatusComplete, "tenant-1"), http.StatusCreated)
	res := f.get(breakdownPath)
	identities := map[string]float64{
		"under_90_days": 1, "from_90_days_to_1_year": 1, "from_1_to_3_years": 1,
		"over_3_years": 2, "unknown": 1, "unverified": 0,
	}
	if got := counts(t, res, "identity_age"); !maps.Equal(got, identities) {
		t.Errorf("identity_age = %v, want %v", got, identities)
	}
	credentials := map[string]float64{
		"under_90_days": 1, "from_90_days_to_1_year": 2, "over_1_year": 2, "unknown": 2,
		"unverified": 0,
	}
	if got := counts(t, res, "credential_age"); !maps.Equal(got, credentials) {
		t.Errorf("credential_age = %v, want %v", got, credentials)
	}
}

// Records that the latest scan did not read completely are still counted, and
// shown as unverified.
func TestBreakdownSaysWhatIsUnverified(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream(breakdownEstate(), record.StatusPartial, "tenant-1"), http.StatusCreated)
	res := f.get(breakdownPath)
	for group, want := range map[string]float64{
		"authentication": 6, "identity_age": 6, "credential_age": 7,
	} {
		if got := counts(t, res, group)["unverified"]; got != want {
			t.Errorf("%s unverified = %v, want %v", group, got, want)
		}
	}
}

// Records that a complete scan no longer lists are not counted, and neither is
// what they held. Identity 2 goes with its secret and federation. Identity 3
// loses its federation and identity 5 its secret.
func TestBreakdownCountsOnlyPresentRecords(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream(breakdownEstate(), record.StatusComplete, "tenant-1"), http.StatusCreated)
	lines := slices.DeleteFunc(breakdownEstate(), func(line record.Line) bool {
		switch line := line.(type) {
		case record.Identity:
			return line.Key == "fake:2"
		case record.Credential:
			return line.Key == "fake:secret-2" || line.Key == "fake:secret-5"
		case record.Relationship:
			return line.Rel == record.RelFederatedWith
		}
		return false
	})
	f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)
	res := f.get(breakdownPath)
	auth := counts(t, res, "authentication")
	want := map[string]float64{
		"stored_only": 1, "stored_and_federated": 0, "federated_only": 0,
		"platform_managed": 2, "none_recorded": 2, "unverified": 0,
	}
	if !maps.Equal(auth, want) {
		t.Errorf("authentication = %v, want %v", auth, want)
	}
	if got := counts(t, res, "credential_age")["from_90_days_to_1_year"]; got != 1 {
		t.Errorf("credentials 90 days to 1 year = %v, want only secret 9 once secret 2 is absent", got)
	}
	if got := counts(t, res, "identity_age")["from_90_days_to_1_year"]; got != 0 {
		t.Errorf("an absent identity is still counted by age: %v", got)
	}
}

func ownerKeys(t *testing.T, res response) []string {
	t.Helper()
	owners, ok := res.body["top_owners"].([]any)
	if !ok {
		t.Fatalf("no top_owners in %s", res.raw)
	}
	keys := []string{}
	for _, owner := range owners {
		keys = append(keys, owner.(map[string]any)["key"].(string))
	}
	return keys
}

// People are ranked by the identities they own, from a source or assigned by
// hand. An identity that owns others is not a person.
func TestBreakdownRanksHumanOwners(t *testing.T) {
	f := newInventoryFixture(t)
	f.upload(f.stream([]record.Line{
		app(1, "Billing"), app(2, "payroll"), app(3, "archive"), app(9, "Owner app"),
		humanOwner(1, "fake:carol", record.AccountEnabled),
		humanOwner(2, "fake:carol", record.AccountEnabled),
		humanOwner(1, "fake:alice", record.AccountEnabled),
		humanOwner(3, "fake:bob", record.AccountDisabled),
		ownedBy(1, 9), ownedBy(2, 9), ownedBy(3, 9),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.expect(http.StatusOK, http.MethodPost, "/api/v1/objects/"+f.objectID("fake:3")+"/owners",
		aliceToken, map[string]any{"key": "fake:alice"})
	res := f.get(breakdownPath)
	// Alice and Carol own two each and share a display name, so the key breaks the tie.
	if got := ownerKeys(t, res); !slices.Equal(got, []string{"fake:alice", "fake:carol", "fake:bob"}) {
		t.Errorf("top owners = %v, want alice and carol with two each, then bob", got)
	}
	first := res.body["top_owners"].([]any)[0].(map[string]any)
	if got := owns(first); got["identities"] != 2 || got["sole"] != 0 {
		t.Errorf("alice owns %v, want 2 identities, none alone", got)
	}
}

// At most ten people are ranked. An absent identity counts for no one.
func TestBreakdownTopOwnersAreTheTenWithMost(t *testing.T) {
	f := newInventoryFixture(t)
	lines := []record.Line{app(1, "Billing"), app(2, "payroll")}
	for n := range 11 {
		lines = append(lines, humanOwner(1, fmt.Sprintf("fake:person-%02d", n), record.AccountEnabled))
	}
	lines = append(lines, humanOwner(2, "fake:person-10", record.AccountEnabled))
	f.upload(f.stream(lines, record.StatusComplete, "tenant-1"), http.StatusCreated)
	got := ownerKeys(t, f.get(breakdownPath))
	if len(got) != 10 || got[0] != "fake:person-10" || got[9] != "fake:person-08" {
		t.Errorf("top owners = %v, want person-10 first, then 00 to 08", got)
	}
	f.upload(f.stream(lines[1:], record.StatusComplete, "tenant-1"), http.StatusCreated)
	got = ownerKeys(t, f.get(breakdownPath))
	if !slices.Equal(got, []string{"fake:person-10"}) {
		t.Errorf("after Billing went absent, top owners = %v, want only person-10", got)
	}
}

func TestBreakdownStaysInItsWorkspace(t *testing.T) {
	f, other := newInventoryFixture(t), newInventoryFixture(t)
	f.upload(f.stream(append(breakdownEstate(),
		humanOwner(1, "fake:alice", record.AccountEnabled)), record.StatusComplete, "tenant-1"),
		http.StatusCreated)
	res := other.get(breakdownPath)
	if got := ownerKeys(t, res); len(got) != 0 {
		t.Errorf("another workspace sees owners %v", got)
	}
	for _, group := range []string{"authentication", "identity_age", "credential_age"} {
		for name, count := range counts(t, res, group) {
			if count != 0 {
				t.Errorf("another workspace counts %s %s = %v", group, name, count)
			}
		}
	}
}
