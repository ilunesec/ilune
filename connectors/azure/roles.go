package azure

import (
	"cmp"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// roleAssignment is the part of an Azure role assignment that Ilune uses.
type roleAssignment struct {
	ID         string `json:"id"`
	Properties struct {
		PrincipalID      string `json:"principalId"`
		PrincipalType    string `json:"principalType"`
		RoleDefinitionID string `json:"roleDefinitionId"`
		Scope            string `json:"scope"`
	} `json:"properties"`
}

// roleDefinition is the part of an Azure role definition that Ilune uses. Its
// name is the definition's GUID.
type roleDefinition struct {
	Name       string `json:"name"`
	Properties struct {
		RoleName    string           `json:"roleName"`
		Type        string           `json:"type"`
		Permissions []rolePermission `json:"permissions"`
	} `json:"properties"`
}

// personalPrincipals are not non-human identities, so the role assignments of
// users and devices are not recorded.
var personalPrincipals = []string{"User", "Device"}

// assignmentList is the role assignments of a subscription, including inherited
// ones, and their role definitions. If the read failed, it holds what was read.
type assignmentList struct {
	assignments []roleAssignment
	definitions map[string]roleDefinition
	// inheritedScopes are the scopes above the subscription in its assignments.
	// The list is complete unless scopesErr is set.
	inheritedScopes []string
	// unjudgedScopes are the scopes of assignments whose role was not read and
	// is not a known built-in role. Such a role may give access to the entries
	// below through its data actions.
	unjudgedScopes map[string]bool
	// err is the first error of reading the definitions or assignments.
	// scopesErr is only about the assignments, which the scopes depend on. It
	// is also set if an assignment has no scope.
	err, scopesErr error
}

// inheritedPart keeps only the inherited grants of one subscription, not its
// whole list.
type inheritedPart struct {
	grants []record.Relationship
	err    error
}

// assignments reads the subscription's role assignments once. If it fails, the
// next unit tries again. The assignments are still read if the definitions
// cannot be, so that their scopes are known.
func (s *scan) assignments() *assignmentList {
	if s.current != nil {
		return s.current
	}
	list := &assignmentList{definitions: map[string]roleDefinition{}}
	base := s.subscriptionPath() + "/providers/Microsoft.Authorization/"
	definitionsErr := armList(s, base+"roleDefinitions?api-version="+authorizationAPIVersion,
		func(definition roleDefinition) error {
			list.definitions[strings.ToLower(definition.Name)] = definition
			return nil
		})
	var unscoped error
	assignmentsErr := armList(s, base+"roleAssignments?api-version="+authorizationAPIVersion,
		func(assignment roleAssignment) error {
			list.assignments = append(list.assignments, assignment)
			if assignment.Properties.Scope == "" {
				unscoped = cmp.Or(unscoped, unscopedError(assignment))
			}
			key := s.scopeRef(assignment.Properties.Scope).Key
			if inherited(assignment.Properties.Scope) &&
				!slices.Contains(list.inheritedScopes, key) {
				list.inheritedScopes = append(list.inheritedScopes, key)
			}
			return nil
		})
	// An assignment without a scope may reach the entries from somewhere that
	// their list of scopes misses.
	list.scopesErr = cmp.Or(assignmentsErr, unscoped)
	// Sort the scopes, because Azure can list them in any order and Ilune does
	// not know the group hierarchy. An entry then only changes when its scopes
	// do.
	slices.Sort(list.inheritedScopes)
	if definitionsErr == nil {
		definitionsErr = s.readUnlistedDefinitions(list)
	}
	list.unjudgedScopes = s.unjudgedScopes(list)
	if err := cmp.Or(definitionsErr, assignmentsErr); err != nil {
		list.err = fmt.Errorf("read the role assignments of subscription %s: %w",
			s.subscription, err)
	}
	s.current = list
	if s.inheritedRequested {
		s.keepInherited(list)
	}
	return list
}

// definitionPath matches a role definition ID. Ilune reads only such an ID, so
// that an ID cannot send the request to another part of Resource Manager.
var definitionPath = regexp.MustCompile(`(?i)^(/[a-z0-9._()-]+)*` +
	`/providers/microsoft\.authorization/roledefinitions/[0-9a-f-]{36}$`)

// readUnlistedDefinitions reads the role definitions that are assigned but not
// listed. Azure only lists roles that can be assigned at the subscription or
// above. A definition that is refused or not found stays unknown. Any other
// error leaves the read incomplete.
func (s *scan) readUnlistedDefinitions(list *assignmentList) error {
	var failed error
	asked := map[string]bool{}
	for _, assignment := range list.assignments {
		if isPersonal(assignment.Properties.PrincipalType) {
			continue
		}
		id := assignment.Properties.RoleDefinitionID
		name := strings.ToLower(path.Base(id))
		if _, listed := list.definitions[name]; listed || asked[name] ||
			!definitionPath.MatchString(id) {
			continue
		}
		asked[name] = true
		read := s.definitionByID(name, id)
		if read.definition != nil {
			list.definitions[name] = *read.definition
		}
		failed = cmp.Or(failed, read.err)
	}
	return failed
}

// unjudgedScopes returns where roles are assigned that may give access to
// entries without Ilune knowing. These are roles that were not read and are not
// known built-in roles. People are left out.
func (s *scan) unjudgedScopes(list *assignmentList) map[string]bool {
	scopes := map[string]bool{}
	for _, assignment := range list.assignments {
		properties := assignment.Properties
		if isPersonal(properties.PrincipalType) || properties.Scope == "" {
			continue
		}
		name := strings.ToLower(path.Base(properties.RoleDefinitionID))
		_, read := list.definitions[name]
		_, builtIn := roleAccess[name]
		if !read && !builtIn {
			scopes[s.scopeRef(properties.Scope).Key] = true
		}
	}
	return scopes
}

// definitionRead holds the definition, or nothing if it was refused or not
// found, or else the error.
type definitionRead struct {
	definition *roleDefinition
	err        error
}

// definitionByID reads one role definition. It keeps the answer for the whole
// scan, including "refused" or "not found", because a role can be assigned in
// many subscriptions. Other errors are not kept.
func (s *scan) definitionByID(name, id string) definitionRead {
	if read, tried := s.definitionsByID[name]; tried {
		return read
	}
	var definition roleDefinition
	_, err := s.client.Get(s.Ctx, s.armBase+id+"?api-version="+authorizationAPIVersion, &definition)
	read := definitionRead{definition: &definition}
	switch {
	case fetch.HasStatus(err, http.StatusForbidden, http.StatusNotFound):
		read = definitionRead{}
	case err != nil:
		// Do not keep the error, so that the next unit tries again.
		return definitionRead{err: fmt.Errorf("read role definition %s: %w", name, err)}
	}
	if s.definitionsByID == nil {
		s.definitionsByID = map[string]definitionRead{}
	}
	s.definitionsByID[name] = read
	return read
}

// retryFailedAssignments forgets a failed read, so that the next unit tries
// again once, not once for every vault page.
func (s *scan) retryFailedAssignments() {
	if s.current != nil && s.current.err != nil {
		s.current = nil
	}
}

// keepInherited keeps the subscription's inherited grants. An assignment
// without a scope may be one of them, so the result is then not complete.
func (s *scan) keepInherited(list *assignmentList) {
	part := &inheritedPart{err: list.err}
	for _, assignment := range list.assignments {
		switch {
		case isPersonal(assignment.Properties.PrincipalType):
		case assignment.Properties.Scope == "":
			part.err = cmp.Or(part.err, unscopedError(assignment))
		case inherited(assignment.Properties.Scope):
			part.grants = append(part.grants,
				s.roleGrant(assignment, list.definitions, inheritedUnit))
		}
	}
	if s.inheritedBy == nil {
		s.inheritedBy = map[string]*inheritedPart{}
	}
	s.inheritedBy[s.subscription] = part
}

// roleAssignments records the role assignments inside the subscription as
// grants. Inherited ones are recorded by inherited_role_assignments. After a
// failed read, it still records what was read. An assignment without a scope
// cannot be recorded, so it leaves the unit incomplete.
func (s *scan) roleAssignments() error {
	list := s.assignments()
	unit := instanceOf(UnitRoleAssignments, s.subscription)
	var unscoped error
	var unknown modelUnknown
	var unjudged unknownRoles
	for _, assignment := range list.assignments {
		if isPersonal(assignment.Properties.PrincipalType) {
			continue
		}
		if assignment.Properties.Scope == "" {
			// The assignment was read, so the unit is partial, not failed.
			s.Progress()
			unscoped = cmp.Or(unscoped, unscopedError(assignment))
			if err := s.warnUnscoped(assignment, unit); err != nil {
				return err
			}
			continue
		}
		if !s.inSubscription(assignment.Properties.Scope) {
			continue
		}
		grant := s.roleGrant(assignment, list.definitions, unit)
		if err := s.Track(s.Emit.Relationship(grant)); err != nil {
			return err
		}
		unknown.add(s, assignment, list.definitions)
		unjudged.add(grant)
	}
	warned := cmp.Or(s.warnModelUnknown(unknown, unit), s.warnUnknownRoles(unjudged, unit))
	if warned != nil {
		return warned
	}
	return cmp.Or(list.err, unscoped)
}

// unknownRoles counts the grants whose role definition was not read. It is
// unknown whether they are privileged.
type unknownRoles struct {
	count int
	first string
}

func (u *unknownRoles) add(grant record.Relationship) {
	if _, judged := grant.Attributes["privileged"]; judged {
		return
	}
	if u.count == 0 {
		u.first = grant.Key
	}
	u.count++
}

func (s *scan) warnUnknownRoles(unknown unknownRoles, unit record.Unit) error {
	if unknown.count == 0 {
		return nil
	}
	return s.Warn(record.Warning{
		Code: "role_definition_unknown", Unit: unit, Count: unknown.count,
		Message: fmt.Sprintf("%d role assignments, the first %s, name a role definition Ilune "+
			"could not read, so whether they are privileged is unknown. Unless a role is one of the "+
			"built-in Key Vault roles that give access to entries, Ilune does not work out who can "+
			"get into the entries of the Azure RBAC vaults in its scope", unknown.count,
			unknown.first),
	})
}

// modelUnknown counts Key Vault role assignments on vaults whose access model
// is unknown. They are recorded but give no access to entries.
type modelUnknown struct {
	count int
	first roleAssignment
}

func (m *modelUnknown) add(
	s *scan, assignment roleAssignment, definitions map[string]roleDefinition,
) {
	definitionID := strings.ToLower(path.Base(assignment.Properties.RoleDefinitionID))
	if len(roleClasses(definitionID, definitions)) == 0 ||
		!s.vaultModelUnknown(strings.ToLower(assignment.Properties.Scope)) {
		return
	}
	if m.count == 0 {
		m.first = assignment
	}
	m.count++
}

// warnModelUnknown warns once about assignments recorded without access because
// their vault's access model is unknown. The unit stays complete, because every
// assignment was read and recorded.
func (s *scan) warnModelUnknown(unknown modelUnknown, unit record.Unit) error {
	if unknown.count == 0 {
		return nil
	}
	return s.Warn(record.Warning{
		Code: "vault_access_model_unknown", Unit: unit, Count: unknown.count,
		Message: fmt.Sprintf("%d Key Vault role assignments, the first %s on %s, are on vaults "+
			"the vault list does not hold or that could not be listed, so their access model "+
			"is unknown and they are recorded without access to entries", unknown.count,
			unknown.first.ID, strings.ToLower(unknown.first.Properties.Scope)),
	})
}

func unscopedError(assignment roleAssignment) error {
	return fmt.Errorf("role assignment %s has no scope", assignment.ID)
}

func (s *scan) warnUnscoped(assignment roleAssignment, unit record.Unit) error {
	return s.Warn(record.Warning{
		Code: "role_assignment_unscoped", Unit: unit, Count: 1,
		Message: fmt.Sprintf("role assignment %s of subscription %s has no scope, so it was "+
			"not recorded", assignment.ID, s.subscription),
	})
}

var inheritedUnit = sdk.UnitKind{
	ID: UnitInheritedRoleAssignments, SubScope: subScopeTenant,
}.Instance()

// inheritedRoleAssignments records each inherited role assignment once. Such an
// assignment reaches every vault and resource below it. A subscription whose
// list failed is read again. The unit is only complete if every list was read.
func (s *scan) inheritedRoleAssignments(subscriptions []subscription) error {
	recorded := map[string]bool{}
	var unjudged unknownRoles
	var failed error
	for _, sub := range subscriptions {
		if err := s.Ctx.Err(); err != nil {
			return err
		}
		part := s.inheritedBy[strings.ToLower(sub.ID)]
		if part == nil || part.err != nil {
			s.use(sub.ID)
			s.assignments()
			part = s.inheritedBy[s.subscription]
		}
		if err := s.recordInherited(part.grants, recorded, &unjudged); err != nil {
			return err
		}
		if part.err != nil {
			failed = cmp.Or(failed, part.err)
			continue
		}
		s.Progress()
	}
	if err := s.warnUnknownRoles(unjudged, inheritedUnit); err != nil {
		return err
	}
	return failed
}

func (s *scan) recordInherited(
	grants []record.Relationship, recorded map[string]bool, unjudged *unknownRoles,
) error {
	for _, grant := range grants {
		if recorded[grant.Key] {
			continue
		}
		recorded[grant.Key] = true
		if err := s.Track(s.Emit.Relationship(grant)); err != nil {
			return err
		}
		unjudged.add(grant)
	}
	return nil
}

// inherited reports whether a scope is above every subscription, such as a
// management group or the root. An empty scope is not.
func inherited(scope string) bool {
	return scope != "" && !strings.HasPrefix(strings.ToLower(scope), "/subscriptions/")
}

// inheritedScopes returns the scopes above the subscription for its Azure RBAC
// vaults, and whether any could not be read. If so, it warns once for each unit
// that entries may be missing scopes.
func (s *scan) inheritedScopes(unit record.Unit) ([]string, bool, error) {
	list := s.assignments()
	unread := list.scopesErr != nil
	if !unread || s.scopesWarned[unit] {
		return list.inheritedScopes, unread, nil
	}
	s.scopesWarned[unit] = true
	// Include only the reason code, because an error can quote what the server
	// sent.
	return list.inheritedScopes, unread, s.Warn(record.Warning{
		Code: "inherited_scopes_unread", Unit: unit, Count: 1,
		Message: fmt.Sprintf("the role assignments of subscription %s could not all be read (%s), so "+
			"its entries may not list every management group that reaches them", s.subscription,
			fetch.Reason(list.scopesErr)),
	})
}

func isPersonal(principalType string) bool {
	for _, personal := range personalPrincipals {
		if strings.EqualFold(principalType, personal) {
			return true
		}
	}
	return false
}

func (s *scan) subscriptionPath() string {
	return "/subscriptions/" + s.subscription
}

// inSubscription reports whether a scope is the subscription or lies below it.
func (s *scan) inSubscription(scope string) bool {
	scope = strings.ToLower(scope)
	return scope == s.subscriptionPath() || strings.HasPrefix(scope, s.subscriptionPath()+"/")
}

// roleGrant records a role assignment. If its role was not read, the grant has
// no privileged attribute, because false would be a guess.
func (s *scan) roleGrant(
	assignment roleAssignment, definitions map[string]roleDefinition, unit record.Unit,
) record.Relationship {
	properties := assignment.Properties
	definitionID := strings.ToLower(path.Base(properties.RoleDefinitionID))
	definition, known := definitions[definitionID]
	scope := strings.ToLower(properties.Scope)
	attributes := map[string]any{
		"grant": record.Ref{
			Key: "azure-role:" + definitionID, RefKind: record.RefDefinition,
			DisplayName: definition.Properties.RoleName,
		},
		"grant_kind":     "role",
		"principal_type": properties.PrincipalType,
	}
	if known {
		attributes["privileged"] = definition.privileged()
	}
	return record.Relationship{
		Key:    namespaceRoleAssignment + ":" + strings.ToLower(assignment.ID),
		Unit:   unit,
		Rel:    record.RelHasPermission,
		Access: s.assignmentAccess(roleClasses(definitionID, definitions), scope),
		From: record.Ref{
			Key: "entra-object:" + s.tenant + "/" + strings.ToLower(properties.PrincipalID),
		},
		To:         s.scopeRef(properties.Scope),
		Attributes: attributes,
	}
}

// scopeRef returns the resource for a scope. The root scope "/" has no resource
// ID and is the same in every tenant, so it is recorded as the tenant. An empty
// scope stays empty, so that it is refused and not taken for the root.
// resourceKey keeps the scope keys of grants and entries the same.
func (s *scan) scopeRef(scope string) record.Ref {
	if scope != "" && strings.Trim(scope, "/") == "" {
		return record.Ref{
			Key: resourceKey("/tenants/" + s.tenant), RefKind: record.RefResource,
			DisplayName: "root scope",
		}
	}
	return record.Ref{
		Key: resourceKey(scope), RefKind: record.RefResource, DisplayName: path.Base(scope),
	}
}

func resourceKey(id string) string {
	return namespaceResource + ":" + strings.TrimRight(strings.ToLower(id), "/")
}

// privilegedRole reports whether a built-in role is Owner, Contributor or an
// Administrator. Custom roles are not judged by name, because anyone can name
// them.
func privilegedRole(name string) bool {
	return name == "Owner" || name == "Contributor" || strings.HasSuffix(name, " Administrator")
}

// probeRoleAssignments asks only for assignments at the subscription itself,
// which is the smallest list.
func (s *scan) probeRoleAssignments() error {
	return armList(s, s.subscriptionPath()+"/providers/Microsoft.Authorization/roleAssignments"+
		"?api-version="+authorizationAPIVersion+"&$filter=atScope()",
		func(roleAssignment) error { return nil })
}
