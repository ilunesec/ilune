package server_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/record"
)

func (f *inventoryFixture) sourcePath() string { return "/api/v1/sources/" + f.source }

// auditActions lists the actions in the audit log, newest first.
func (f *inventoryFixture) auditActions() string {
	f.t.Helper()
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	var actions []string
	events, _ := audit.body["events"].([]any)
	for _, event := range events {
		fields, _ := event.(map[string]any)
		action, _ := fields["action"].(string)
		actions = append(actions, action)
	}
	return strings.Join(actions, " ")
}

// auditDetail returns one field of the newest audit event with action.
func (f *inventoryFixture) auditDetail(action, field string) any {
	f.t.Helper()
	audit := f.expect(http.StatusOK, http.MethodGet, "/api/v1/audit", aliceToken, nil)
	events, _ := audit.body["events"].([]any)
	for _, event := range events {
		fields, _ := event.(map[string]any)
		if fields["action"] == action {
			detail, _ := fields["detail"].(map[string]any)
			return detail[field]
		}
	}
	return nil
}

// A disabled source cancels its open requests and refuses new requests and
// uploads. Settings that the request leaves out are cleared.
func TestDisabledSourceRefusesScansAndUploads(t *testing.T) {
	f := newInventoryFixture(t)
	scanner, _ := f.newScanner()
	f.requestScan(http.StatusAccepted, nil)

	disabled := f.expect(http.StatusOK, http.MethodPut, f.sourcePath(), aliceToken,
		map[string]any{"enabled": false, "environment": "testing", "ends_on": "2027-01-31"})
	if disabled.body["enabled"] != false || disabled.body["environment"] != "testing" ||
		disabled.body["ends_on"] != "2027-01-31" {
		t.Errorf("disabled source = %s", disabled.raw)
	}
	requests := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+scanner, aliceToken,
		nil).body["scan_requests"].([]any)
	if len(requests) != 1 || requests[0].(map[string]any)["state"] != "cancelled" {
		t.Errorf("scan requests after disabling = %v, want the open one cancelled", requests)
	}
	if res := f.requestScan(http.StatusConflict, nil); !strings.Contains(res.raw, "disabled") {
		t.Errorf("request of a disabled source = %s, want it refused as disabled", res.raw)
	}
	data := f.stream([]record.Line{app(1, "App 1")}, record.StatusComplete, "tenant-1")
	if res := f.upload(data, http.StatusConflict); !strings.Contains(res.raw, "disabled") {
		t.Errorf("upload to a disabled source = %s, want it refused as disabled", res.raw)
	}

	enabled := f.expect(http.StatusOK, http.MethodPut, f.sourcePath(), aliceToken,
		map[string]any{"enabled": true})
	if enabled.body["ends_on"] != nil || enabled.body["environment"] != nil {
		t.Errorf("enabled source = %s, want the settings left out cleared", enabled.raw)
	}
	f.upload(data, http.StatusCreated)
	if actions := f.auditActions(); strings.Count(actions, "source.changed") != 2 {
		t.Errorf("audit = %s, want two source.changed events", actions)
	}
}

// leaks returns the GET operations without path parameters whose response
// contains marker.
func (f *inventoryFixture) leaks(marker string) []string {
	f.t.Helper()
	var found []string
	for _, op := range contractOperations(f.t) {
		if op.method != http.MethodGet || strings.Contains(op.path, "00000000-") {
			continue
		}
		res := f.call(op.method, op.path, aliceToken, nil)
		if res.status >= http.StatusInternalServerError {
			f.t.Errorf("GET %s = %d: %s", op.path, res.status, res.raw)
		}
		if strings.Contains(res.raw, marker) {
			found = append(found, op.path)
		}
	}
	return found
}

// Deleting a source hides it, its records and its runs from every query at once,
// refuses its uploads, and frees its name; only an Administrator lists it
// among the deleted.
func TestDeletedSourceLeavesEveryAnswer(t *testing.T) {
	f := newInventoryFixture(t)
	deleted := f.source
	data := f.stream([]record.Line{app(1, "leak-marker-app")}, record.StatusComplete, "tenant-1")
	f.upload(data, http.StatusCreated)
	f.useSecondSource()
	kept := f.source
	keptScan := f.stream([]record.Line{app(1, "shared-app"), app(2, "kept-app")},
		record.StatusComplete, "tenant-2")
	f.upload(keptScan, http.StatusCreated)
	// The deleted source reports the shared finding last, so the finding is
	// shown with it.
	f.source = deleted
	f.upload(f.stream([]record.Line{
		app(1, "leak-marker-app"), app(3, "only-in-deleted"), app(4, "never-taken-over"),
	}, record.StatusComplete, "tenant-1"), http.StatusCreated)
	// Only the deleted source has fake:4. It has an owner assigned by hand.
	gone := f.objectID("fake:4")
	inWorkspaceAsOwner(t, f.access.Workspace, `INSERT INTO manual_owners
		(workspace_id, object_id, owner_key, display_name, contact, assigned_by, assigned_at)
		VALUES (current_setting('ilune.workspace_id')::uuid, '`+gone+`', 'entra-object:t/hand',
		        'Hand Assigned', 'hand@example.test', 'test', now())`)
	f.expect(http.StatusOK, http.MethodGet, "/api/v1/objects/"+gone+"/owners", aliceToken, nil)
	if before := f.leaks("leak-marker-app"); len(before) == 0 {
		t.Fatal("no answer showed the source's identity before the delete, so the probe proves nothing")
	}

	f.setRole(bob, access.RoleOperator)
	f.expect(http.StatusForbidden, http.MethodDelete, "/api/v1/sources/"+deleted, bobToken, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/sources/"+deleted, aliceToken, nil)

	if after := f.leaks("leak-marker-app"); len(after) > 0 {
		t.Errorf("after the delete, these still show its identity: %v", after)
	}
	// The audit log still names the source, to show that it was deleted.
	if after := f.leaks(deleted); len(after) > 0 && !slices.Equal(after, []string{"/api/v1/audit"}) {
		t.Errorf("after the delete, these still name the source: %v", after)
	}
	if kept := f.leaks("kept-app"); len(kept) == 0 {
		t.Error("the other source's identity left every answer too")
	}
	if got := f.openChecks(); !slices.Contains(got, "no_owner fake:1") {
		t.Errorf("open findings = %v, want the kept source's no_owner fake:1 still open", got)
	}
	// Only the deleted source had the finding of fake:3. The kept source now
	// reports it and takes it over.
	f.source = kept
	f.upload(f.stream([]record.Line{app(1, "shared-app"), app(2, "kept-app"), app(3, "now-kept")},
		record.StatusComplete, "tenant-2"), http.StatusCreated)
	if got := f.openChecks(); !slices.Contains(got, "no_owner fake:3") {
		t.Errorf("open findings = %v, want no_owner fake:3, now the kept source's", got)
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/api/v1/sources/"+deleted, aliceToken, nil)
	// An object only the deleted source recorded is gone too, key and owners.
	for _, path := range []string{
		"/api/v1/objects/" + gone, "/api/v1/objects/" + gone + "/history",
		"/api/v1/objects/" + gone + "/owners", "/api/v1/identities/" + gone,
		"/api/v1/events?object_id=" + gone,
	} {
		f.expect(http.StatusNotFound, http.MethodGet, path, aliceToken, nil)
	}
	f.source = deleted
	f.upload(data, http.StatusNotFound)

	list := f.expect(http.StatusOK, http.MethodGet, "/api/v1/sources?deleted=true", aliceToken, nil)
	if len(list.list) != 1 || list.list[0].(map[string]any)["deleted_by"] == nil {
		t.Errorf("deleted sources = %s, want this one with who deleted it", list.raw)
	}
	f.expect(http.StatusForbidden, http.MethodGet, "/api/v1/sources?deleted=true", bobToken, nil)
	f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken,
		map[string]any{
			"name": "tenant-one", "integration": "fake",
			"config": map[string]string{"tenant_id": "tenant-1"},
		})
	if name := f.auditDetail("source.deleted", "name"); name != "tenant-one" {
		t.Errorf("source.deleted names %v, want tenant-one", name)
	}
}

// Only a deleted source can be purged. Asking twice changes nothing.
func TestPurgeIsAskedOfADeletedSourceOnce(t *testing.T) {
	f := newInventoryFixture(t)
	purge := f.sourcePath() + "/purge"
	f.expect(http.StatusNotFound, http.MethodPost, purge, aliceToken, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	first := f.expect(http.StatusAccepted, http.MethodPost, purge, aliceToken, nil)
	again := f.expect(http.StatusAccepted, http.MethodPost, purge, aliceToken, nil)
	if first.body["purge_requested_at"] == nil ||
		first.body["purge_requested_at"] != again.body["purge_requested_at"] {
		t.Errorf("purge asked = %s, then %s; want one request time kept", first.raw, again.raw)
	}
	if actions := f.auditActions(); !strings.Contains(actions, "source.purge_requested") {
		t.Errorf("audit = %s, want source.purge_requested", actions)
	}
}

// A source can be added to a scanner's list when it is created. An unknown
// scanner creates nothing.
func TestCreateSourceOnAScanner(t *testing.T) {
	f := newInventoryFixture(t)
	scanner, _ := f.newScanner()
	body := map[string]any{
		"name": "tenant-two", "integration": "fake",
		"config":     map[string]string{"tenant_id": "tenant-2"},
		"scanner_id": "00000000-0000-0000-0000-000000000001",
	}
	f.expect(http.StatusBadRequest, http.MethodPost, "/api/v1/sources", aliceToken, body)
	body["scanner_id"] = scanner
	created := f.expect(http.StatusCreated, http.MethodPost, "/api/v1/sources", aliceToken, body)
	if created.body["created_by"] == nil {
		t.Errorf("created source = %s, want who created it", created.raw)
	}
	listed := f.expect(http.StatusOK, http.MethodGet, "/api/v1/scanners/"+scanner, aliceToken, nil)
	if !strings.Contains(listed.raw, `"tenant-two"`) {
		t.Errorf("scanner = %s, want tenant-two on its list", listed.raw)
	}
}

// Changes to a source that does not exist, is deleted or is described wrongly
// are refused, and only an Administrator may delete or purge.
func TestSourceChangesAreRefusedWhenWrong(t *testing.T) {
	f := newInventoryFixture(t)
	unknown := "/api/v1/sources/00000000-0000-0000-0000-000000000001"
	f.expect(http.StatusNotFound, http.MethodPut, unknown, aliceToken, map[string]any{"enabled": true})
	f.expect(http.StatusNotFound, http.MethodDelete, unknown, aliceToken, nil)
	f.expect(http.StatusBadRequest, http.MethodPut, f.sourcePath(), aliceToken,
		map[string]any{"enabled": true, "environment": "lab"})

	f.setRole(bob, access.RoleOperator)
	f.expect(http.StatusOK, http.MethodPut, f.sourcePath(), bobToken, map[string]any{"enabled": true})
	f.expect(http.StatusForbidden, http.MethodPost, f.sourcePath()+"/purge", bobToken, nil)

	f.expect(http.StatusNoContent, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	f.expect(http.StatusNotFound, http.MethodPut, f.sourcePath(), aliceToken,
		map[string]any{"enabled": true})
	f.expect(http.StatusNotFound, http.MethodPost, f.sourcePath()+"/scans", aliceToken, nil)
}

// A source cannot be deleted during an upload. The rest of the upload would be
// refused and the run would never finish.
func TestDeleteWaitsForAnUploadInProgress(t *testing.T) {
	f := newInventoryFixture(t)
	inWorkspaceAsOwner(t, f.access.Workspace, `INSERT INTO scan_runs
		(workspace_id, source_id, sequence, trigger, actor, state)
		VALUES (current_setting('ilune.workspace_id')::uuid, '`+f.source+`', 1, 'upload',
		        'test', 'running')`)
	res := f.expect(http.StatusConflict, http.MethodDelete, f.sourcePath(), aliceToken, nil)
	if !strings.Contains(res.raw, "still being stored") {
		t.Errorf("delete during an upload = %s, want it refused for the upload", res.raw)
	}
	f.expect(http.StatusOK, http.MethodGet, f.sourcePath(), aliceToken, nil)
}

// Findings that used the deleted source's grants or usage resolve at once,
// without another scan.
func TestDeletingASourceEvaluatesTheIdentitiesItsGrantsReach(t *testing.T) {
	old := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	unused := []string{"external_privileged fake:1", "privileged_stale fake:1", "stale fake:1"}
	cases := []struct {
		name string
		// own and deleted are what the identity's source and the deleted
		// source record besides the identity itself.
		own, deleted  []record.Line
		before, after []string
	}{
		{
			name: "its only privileged grant", deleted: []record.Line{grant(1, true)},
			before: []string{"external_privileged fake:1"},
		},
		{
			name: "its only privileged grant of an unused identity",
			own:  []record.Line{usedAt(1, &old)}, deleted: []record.Line{grant(1, true)},
			before: unused, after: []string{"stale fake:1"},
		},
		{
			name: "its usage of an identity privileged in its own source",
			own:  []record.Line{grant(1, true)}, deleted: []record.Line{usedAt(1, &old)},
			before: unused, after: []string{"external_privileged fake:1"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			f.upload(f.stream(append([]record.Line{thirdParty(1, "Vendor")}, c.own...),
				record.StatusComplete, "tenant-1"), http.StatusCreated)
			f.useSecondSource()
			f.upload(f.stream(c.deleted, record.StatusComplete, "tenant-2"), http.StatusCreated)
			if got := f.crossSourceChecks(); !slices.Equal(got, c.before) {
				t.Fatalf("before the delete: %v, want %v", got, c.before)
			}
			f.expect(http.StatusNoContent, http.MethodDelete, f.sourcePath(), aliceToken, nil)
			if got := f.crossSourceChecks(); !slices.Equal(got, c.after) {
				t.Errorf("after the delete: %v, want %v", got, c.after)
			}
		})
	}
}

// The identity's unit was only partly read, so Ilune cannot tell whether the
// finding still applies. It stays open.
func TestDeletingASourceKeepsAFindingOfAPartialUnit(t *testing.T) {
	f := newInventoryFixture(t)
	identity := f.source
	vendor := []record.Line{thirdParty(1, "Vendor")}
	f.upload(f.stream(vendor, record.StatusComplete, "tenant-1"), http.StatusCreated)
	f.useSecondSource()
	granting := f.source
	f.upload(f.stream([]record.Line{grant(1, true)}, record.StatusComplete, "tenant-2"),
		http.StatusCreated)
	f.source = identity
	f.upload(f.stream(vendor, record.StatusPartial, "tenant-1"), http.StatusCreated)
	f.expect(http.StatusNoContent, http.MethodDelete, "/api/v1/sources/"+granting, aliceToken,
		nil)
	if got := f.crossSourceChecks(); !slices.Equal(got, []string{"external_privileged fake:1"}) {
		t.Errorf("after the delete: %v, want external_privileged fake:1 still open", got)
	}
}

// crossSourceChecks are the open findings of the checks that read grants or
// usage another source records.
func (f *inventoryFixture) crossSourceChecks() []string {
	f.t.Helper()
	var checks []string
	for _, check := range f.openChecks() {
		name, _, _ := strings.Cut(check, " ")
		if name == "external_privileged" || name == "privileged_stale" || name == "stale" {
			checks = append(checks, check)
		}
	}
	return checks
}
