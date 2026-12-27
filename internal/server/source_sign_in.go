package server

import (
	"fmt"
	"slices"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// A test older than a day, in seconds, says little about the sign-in now.
const maxSignInAge = 86400

// addSignIn adds the sign-in result from a ping, if it carries one. Only the
// fixed words are accepted, so that nothing from a source is stored.
func addSignIn(source *access.ReportedSource, report *apiserver.SignInReport) error {
	if report == nil {
		return nil
	}
	if !report.Result.Valid() || report.AgeSeconds < 0 || report.AgeSeconds > maxSignInAge {
		return badRequestError{message: fmt.Sprintf("sign_in needs a result that the contract "+
			"lists and an age_seconds from 0 to %d", maxSignInAge)}
	}
	source.SignIn = &access.SignInReport{
		Result: string(report.Result), AgeSeconds: int32(report.AgeSeconds),
	}
	return nil
}

// sourceSignIn returns what Ilune knows about signing in to the listed source,
// or nil.
func sourceSignIn(row db.ScannerSourcesRow) *apiserver.SignIn {
	if !row.SignInResult.Valid {
		return nil
	}
	return &apiserver.SignIn{
		Result:    apiserver.SignInResult(row.SignInResult.String),
		CheckedAt: row.SignInCheckedAt.Time,
	}
}

// shownSignIn returns what an upload proves about signing in to the source: an
// area that was read proves that it worked, and only unreachable areas prove
// that the source did not answer. An upload that failed as a whole proves
// nothing.
func shownSignIn(result ingest.Result) string {
	units := result.Coverage
	read := func(unit ingest.UnitResult) bool {
		return unit.Status == record.StatusComplete || unit.Status == record.StatusPartial
	}
	refused := func(unit ingest.UnitResult) bool { return unit.Reason == fetch.ReasonSignInFailed }
	answered := func(unit ingest.UnitResult) bool {
		return unit.Status != record.StatusFailed || unit.Reason != fetch.ReasonUnreachable
	}
	switch {
	case result.Problem != "" || len(units) == 0:
		return ""
	case slices.ContainsFunc(units, read):
		return string(apiserver.SignedIn)
	case slices.ContainsFunc(units, refused):
		return string(apiserver.SignInFailed)
	case !slices.ContainsFunc(units, answered):
		return string(apiserver.Unreachable)
	}
	return ""
}
