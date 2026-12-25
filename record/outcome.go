package record

// DeriveOutcome computes a run's outcome from its coverage assertions. The
// discovery runtime and ingestion both use it, so they read the coverage of a
// scan the same way.
//
// required reports whether a unit instance belongs to a required unit kind.
// warnings is the number of warnings raised during the run.
func DeriveOutcome(
	assertions []Assertion, required func(Unit) bool, warnings int, cancelled bool,
) Outcome {
	if cancelled {
		return OutcomeCancelled
	}
	complete, requiredIncomplete := tally(assertions, required)
	switch {
	case complete == 0:
		return OutcomeFailed
	case requiredIncomplete:
		return OutcomePartial
	case complete == len(assertions) && warnings == 0:
		return OutcomeComplete
	default:
		return OutcomeCompleteWithWarnings
	}
}

// tally counts the complete assertions and reports whether any required unit
// instance is incomplete.
func tally(assertions []Assertion, required func(Unit) bool) (int, bool) {
	complete := 0
	requiredIncomplete := false
	for _, a := range assertions {
		if a.Status == StatusComplete {
			complete++
			continue
		}
		if required(a.Unit) {
			requiredIncomplete = true
		}
	}
	return complete, requiredIncomplete
}
