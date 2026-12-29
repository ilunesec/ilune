package ingest

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// warningUnreadableDate is the warning for dates that Ilune cannot use. Its area
// can stay complete: every record of it was read, and only a date in it is
// unknown.
const warningUnreadableDate = "unreadable_date"

// longestUTCTime is the longest RFC 3339 time in UTC with at most nanoseconds.
const longestUTCTime = len("2006-01-02T15:04:05.999999999Z")

// usableDates returns the line with its dates in a form that the database and
// the API can read, and how many of them cannot be used at all.
//
// It returns nil for a usage record whose last use cannot be used. Stored without
// the date, the record would say that there was no use, so it is left out and
// the use is not measured.
func usableDates(line record.Line) (record.Line, int) {
	var d dates
	switch typed := line.(type) {
	case record.Identity:
		typed.CreatedAt = d.time(typed.CreatedAt)
		return typed, d.unusable
	case record.Credential:
		typed.CreatedAt, typed.Expiry = d.time(typed.CreatedAt), d.expiry(typed.Expiry)
		return typed, d.unusable
	case record.SecretEntry:
		typed.CreatedAt, typed.UpdatedAt = d.time(typed.CreatedAt), d.time(typed.UpdatedAt)
		typed.Expiry = d.expiry(typed.Expiry)
		return typed, d.unusable
	case record.Usage:
		if typed.LastUsedAt = d.time(typed.LastUsedAt); d.unusable > 0 {
			return nil, d.unusable
		}
		return typed, 0
	default:
		return line, 0
	}
}

// dates counts the dates of one record that cannot be used.
type dates struct{ unusable int }

// time returns at in UTC, or nil, which means unknown.
func (d *dates) time(at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	utc, ok := usableTime(*at)
	if !ok {
		d.unusable++
		return nil
	}
	return &utc
}

func (d *dates) expiry(value string) string {
	usable, ok := usableExpiry(value)
	if !ok {
		d.unusable++
	}
	return usable
}

// usableTime returns at in UTC, and whether it can be used. The database has no
// year 0, the API cannot write a year above 9999, and year 1 is a placeholder
// that would read as long ago.
func usableTime(at time.Time) (time.Time, bool) {
	utc := at.UTC()
	// The database rounds to microseconds, which can carry into the next year.
	year := utc.Round(time.Microsecond).Year()
	return utc, year >= 2 && year <= 9999
}

// usableExpiry returns an expiry in a form that the database can read, and
// whether it can be used. One that cannot is unknown, never "none", which would
// say that the credential never expires. A time that is already in UTC form
// stays byte for byte, so that the stored record does not change.
func usableExpiry(value string) (string, bool) {
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value, true // "none" or "unknown": Validate refuses anything else.
	}
	utc, ok := usableTime(at)
	if !ok {
		return record.ExpiryUnknown, false
	}
	if strings.HasSuffix(value, "Z") && !strings.Contains(value, ",") &&
		len(value) <= longestUTCTime {
		return value, true
	}
	return utc.Format(time.RFC3339Nano), true
}

// end checks the trailer, then adds one warning for each area with dates that
// cannot be used. The trailer cannot count these warnings, so they come after
// the check.
func (got *received) end(scope []record.Unit) error {
	if err := verifyTrailer(*got, scope); err != nil {
		return err
	}
	for _, unit := range slices.Sorted(maps.Keys(got.unreadable)) {
		if err := got.warn(record.Warning{
			Type: record.TypeWarning, Code: warningUnreadableDate, Unit: unit,
			Message: "dates that Ilune cannot use were stored as unknown",
			Count:   got.unreadable[unit],
		}); err != nil {
			return err
		}
	}
	return nil
}

// keep counts the dates of a data record that cannot be used, and reports
// whether the record is stored.
func (got *received) keep(line record.Line) bool {
	usable, unusable := usableDates(line)
	if unusable > 0 {
		unit, _, _, _ := describe(line)
		got.unreadable[unit] += unusable
	}
	return usable != nil
}
