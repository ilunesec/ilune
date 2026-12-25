package server

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
)

func instance(
	source uuid.UUID, unit, status string, at time.Time, reason string,
) db.AreaInstancesRow {
	row := db.AreaInstancesRow{SourceID: source, Unit: unit, LastStatus: status, Reason: reason}
	if !at.IsZero() {
		row.CompleteFinishedAt = pgtype.Timestamptz{Time: at, Valid: true}
		row.CompleteRun = pgtype.UUID{Bytes: uuid.New(), Valid: true}
	}
	return row
}

// An area with several instances, such as one per Azure subscription, is read
// only if all are. Its read time is the oldest one. Otherwise each reason is
// listed once.
func TestGroupAreas(t *testing.T) {
	source := uuid.New()
	early := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	late := early.Add(48 * time.Hour)
	areas := groupAreas([]db.AreaInstancesRow{
		instance(source, "secrets/sub-a", "complete", late, ""),
		instance(source, "secrets/sub-b", "complete", early, ""),
		instance(source, "keys/sub-a", "skipped", early, "permission_missing"),
		instance(source, "keys/sub-b", "failed", time.Time{}, "provider_error"),
		instance(source, "keys/sub-c", "skipped", time.Time{}, "permission_missing"),
		// This one is complete, but its complete run is gone, so it does not
		// count as read.
		instance(source, "vaults/subscription", "complete", time.Time{}, ""),
	})[source]
	if len(areas) != 3 {
		t.Fatalf("areas = %+v, want secrets, keys and vaults", areas)
	}
	secrets, keys, vaults := areas[0], areas[1], areas[2]
	if secrets.Area != "secrets" || !secrets.Read || secrets.ReadAt == nil ||
		!secrets.ReadAt.Equal(early) || len(secrets.Reasons) != 0 {
		t.Errorf("secrets = %+v, want read at the oldest read", secrets)
	}
	if keys.Read || keys.ReadAt != nil ||
		len(keys.Reasons) != 2 || keys.Reasons[0] != "permission_missing" ||
		keys.Reasons[1] != "provider_error" {
		t.Errorf("keys = %+v, want not read, each reason once", keys)
	}
	if vaults.Read || vaults.ReadAt != nil {
		t.Errorf("vaults = %+v, want not read without its complete run", vaults)
	}
}

// Areas are grouped by source, in the order they first appear. An area is not
// read if an instance is partial, or complete without a recorded complete run,
// and it has a reason.
func TestGroupAreasBySource(t *testing.T) {
	one, two := uuid.New(), uuid.New()
	at := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	grouped := groupAreas([]db.AreaInstancesRow{
		instance(one, "apps/tenant", "complete", at, ""),
		instance(two, "apps/tenant", "partial", at, "throttled"),
		instance(one, "users/tenant", "complete", time.Time{}, ""),
	})
	if len(grouped[one]) != 2 || len(grouped[two]) != 1 {
		t.Fatalf("grouped = %+v, want two areas for one source and one for the other", grouped)
	}
	if !grouped[one][0].Read || grouped[one][0].Area != "apps" {
		t.Errorf("source one apps = %+v, want read", grouped[one][0])
	}
	users := grouped[one][1]
	if users.Read || len(users.Reasons) != 1 || users.Reasons[0] != "run_not_reconcilable" {
		t.Errorf("source one users = %+v, want not read: no complete run recorded", users)
	}
	if apps := grouped[two][0]; apps.Read || len(apps.Reasons) != 1 || apps.Reasons[0] != "throttled" {
		t.Errorf("source two apps = %+v, want not read, throttled", apps)
	}
}

// An area that is read again must not show as not read while the new run is
// still finishing. Until then, the read counts from the run's start.
func TestAreaReadWhileItsRunFinishes(t *testing.T) {
	source := uuid.New()
	started := time.Date(2026, 11, 2, 6, 0, 0, 0, time.UTC)
	row := db.AreaInstancesRow{
		SourceID: source, Unit: "apps/tenant", LastStatus: "complete",
		CompleteRun:       pgtype.UUID{Bytes: uuid.New(), Valid: true},
		CompleteStartedAt: pgtype.Timestamptz{Time: started, Valid: true},
	}
	apps := groupAreas([]db.AreaInstancesRow{row})[source][0]
	if !apps.Read || apps.ReadAt == nil || !apps.ReadAt.Equal(started) {
		t.Errorf("apps = %+v, want read at its run's start", apps)
	}
}

// A unit with no instance part is its own area, even if the unit is empty. A
// read area shows the run of its oldest complete read.
func TestGroupAreasOddUnits(t *testing.T) {
	source := uuid.New()
	early := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	older := instance(source, "apps/a", "complete", early, "")
	newer := instance(source, "apps/b", "complete", early.Add(time.Hour), "")
	areas := groupAreas([]db.AreaInstancesRow{
		instance(source, "users", "skipped", time.Time{}, "licence_required"),
		instance(source, "", "failed", time.Time{}, ""),
		newer, older,
	})[source]
	if len(areas) != 3 || areas[0].Area != "users" || areas[1].Area != "" ||
		areas[2].Area != "apps" {
		t.Fatalf("areas = %+v, want users, the empty unit and apps", areas)
	}
	if areas[1].Read || len(areas[1].Reasons) != 0 {
		t.Errorf("empty unit = %+v, want not read with no reason", areas[1])
	}
	if apps := areas[2]; apps.RunId == nil || *apps.RunId != older.CompleteRun.Bytes {
		t.Errorf("apps = %+v, want the run of its oldest complete read", apps)
	}
}
