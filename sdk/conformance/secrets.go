package conformance

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/sdk"
)

// secretMarker stands for a secret value in a fake source's responses. The
// suite looks for exactly these bytes in the output.
const secretMarker = "SECRET-VALUE-MUST-NEVER-APPEAR"

// checkSecrets fails if the marker appears in a record, a warning, a coverage
// reason, an error or a prediction. It also fails if no response contained the
// marker, because the check would then prove nothing.
func checkSecrets(t *testing.T, fixture Fixture, clean result) {
	t.Helper()
	checked := setup(t, fixture, nil)
	predictions, err := checked.connector.Check(context.Background(),
		sdk.Request{Config: maps.Clone(fixture.Config), HTTP: checked.client})
	reportRefused(t, checked.refusals.list())
	if err != nil {
		if strings.Contains(err.Error(), secretMarker) {
			t.Error("the planted secret value reached the output: Check's error")
		}
		t.Errorf("Check: %v", err)
	}
	for _, leak := range leaks(clean, predictions) {
		t.Errorf("the planted secret value reached the output: %s", leak)
	}
	if problem := unplanted(clean.planted || checked.recorder.sawMarker()); problem != "" {
		t.Error(problem)
	}
}

// unplanted returns a message that says where to put the marker, if no response
// contained it. It does this even if the run or Check failed, so that the
// author sees both problems at once.
func unplanted(planted bool) string {
	if planted {
		return ""
	}
	return fmt.Sprintf("no response of the fake source contains %s. Plant it wherever the "+
		"source's API could return a secret value, such as a secret's value, a key's private "+
		"part, a token or a password field. If the API never returns one, plant it in a field "+
		"the connector must ignore, so this check can see whether the connector copies it",
		secretMarker)
}

// leaks lists every place in the run's output, its error and the predictions
// that contains the marker.
func leaks(clean result, predictions []sdk.Prediction) []string {
	found := make([]string, 0, len(clean.leaked))
	for _, line := range clean.leaked {
		found = append(found, "stream line "+line)
	}
	if clean.err != nil && strings.Contains(clean.err.Error(), secretMarker) {
		found = append(found, "scan error "+clean.err.Error())
	}
	for _, prediction := range predictions {
		if strings.Contains(prediction.Detail, secretMarker) ||
			strings.Contains(string(prediction.Unit), secretMarker) {
			found = append(found, fmt.Sprintf("prediction for %s: %s", prediction.Unit,
				prediction.Detail))
		}
	}
	return found
}
