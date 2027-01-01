// Package entra is the Ilune connector for Microsoft Entra ID. It reads
// applications, service principals and their credentials, owners, trusts,
// grants and sign-in activity from Microsoft Graph, with read-only calls.
package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.2.0"

// GraphHost is the Microsoft Graph host for the global cloud. The hosts setting
// of an Entra ID source must include it.
const GraphHost = "graph.microsoft.com"

// Coverage unit kinds. Every unit has the single sub-scope "tenant".
const (
	UnitApplications      = "applications"
	UnitServicePrincipals = "service_principals"
	UnitAppPermissions    = "app_permissions"
	UnitDirectoryRoles    = "directory_roles"
	UnitDelegatedGrants   = "delegated_grants"
	UnitAgentBlueprints   = "agent_blueprints"
	UnitAgentIdentities   = "agent_identities"
	UnitAgentUsers        = "agent_users"
	UnitSignInActivity    = "sign_in_activity"
	//nolint:gosec // G101: a coverage unit name, not a credential.
	UnitCredentialActivity = "credential_activity"
)

// Application permissions of Microsoft Graph.
const (
	permissionApplications       = "Application.Read.All"
	permissionRoles              = "RoleManagement.Read.Directory"
	permissionDelegatedGrants    = "DelegatedPermissionGrant.Read.All"
	permissionBlueprints         = "AgentIdentityBlueprint.Read.All"
	permissionBlueprintPrincipal = "AgentIdentityBlueprintPrincipal.Read.All"
	permissionAgentIdentities    = "AgentIdentity.Read.All"
	permissionUsers              = "User.Read.All"
	permissionAuditLog           = "AuditLog.Read.All"
)

const (
	subScopeTenant = "tenant"
	configTenantID = "tenant_id"
)

// tenantGUID matches a tenant ID. Signing in also works with a domain name, but
// the keys must use the ID, or they would not match the Azure connector's keys.
var tenantGUID = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// checkTenant refuses a tenant_id that is not a GUID. ilune validate checks this
// too, but a configuration may not have been validated.
func checkTenant(config map[string]string) error {
	tenant := config[configTenantID]
	if tenantGUID.MatchString(tenant) {
		return nil
	}
	return fmt.Errorf("%s must be the tenant ID, a GUID such as "+
		"00000000-0000-0000-0000-000000000000, not a domain name. The Microsoft Entra admin "+
		"center shows it under Overview as Tenant ID", configTenantID)
}

const (
	kindApplication      = "entra.application"
	kindServicePrincipal = "entra.service_principal"
	kindManagedIdentity  = "entra.managed_identity"

	kindAgentBlueprint          = "entra.agent_blueprint"
	kindAgentBlueprintPrincipal = "entra.agent_blueprint_principal"
	kindAgentIdentity           = "entra.agent_identity"
	kindAgentUser               = "entra.agent_user"
)

// Connector reads Microsoft Entra ID through Microsoft Graph.
type Connector struct {
	graphBase string
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error
}

// New returns the connector for the global Microsoft cloud.
func New() *Connector {
	return &Connector{graphBase: "https://" + GraphHost, now: time.Now}
}

// graph returns a Graph client that makes its requests through req.HTTP.
func (c *Connector) graph(req sdk.Request) *graph {
	return &graph{client: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep}, base: c.graphBase}
}

var (
	relationshipTypes = []record.Type{record.TypeRelationship}
	agentTypes        = []record.Type{record.TypeIdentity, record.TypeRelationship}
	usageTypes        = []record.Type{record.TypeUsage}
	directoryTypes    = []record.Type{
		record.TypeIdentity, record.TypeCredential, record.TypeRelationship,
	}
)

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "entra",
		DisplayName: "Microsoft Entra ID",
		Hosts:       func(map[string]string) []string { return []string{GraphHost} },
		Version:     Version,
		Namespaces: []string{
			"entra-app", "entra-object", "entra-credential", "entra-fic", "entra-instance",
			"entra-owned-by", "entra-approle-assignment", "entra-role-assignment",
			"entra-oauth2-grant", "entra-sponsor", "entra-agent-parent",
		},
		SignIn: sdk.SignIn{
			AuthMethods: []string{"azure"},
			// A federated token means there is no secret to store or rotate
			// (OWASP NHI7).
			CredentialType: "workload_identity",
		},
		IdentityKinds: []string{
			kindApplication, kindServicePrincipal, kindManagedIdentity,
			kindAgentBlueprint, kindAgentBlueprintPrincipal, kindAgentIdentity, kindAgentUser,
		},
		Units: units(),
		Config: []sdk.ConfigField{{
			Name:     configTenantID,
			Help:     "the ID of the Microsoft Entra tenant to scan",
			Required: true,
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"object_id":              sdk.AttrString,
				"app_id":                 sdk.AttrString,
				"sign_in_audience":       sdk.AttrString,
				"publisher_domain":       sdk.AttrString,
				"service_principal_type": sdk.AttrString,
				"owner_tenant_id":        sdk.AttrString,
				"has_service_principal":  sdk.AttrBool,
			},
			record.TypeCredential: {
				"valid_from": sdk.AttrString,
				"key_usage":  sdk.AttrString,
			},
			record.TypeRelationship: {
				"basis":          sdk.AttrString,
				"issuer":         sdk.AttrString,
				"subject":        sdk.AttrString,
				"audiences":      sdk.AttrStrings,
				"grant":          sdk.AttrRef,
				"grant_kind":     sdk.AttrString,
				"privileged":     sdk.AttrBool,
				"scopes":         sdk.AttrStrings,
				"on_behalf_of":   sdk.AttrRef,
				"app_defined_in": sdk.AttrString,
			},
		},
	}
}

func units() []sdk.UnitKind {
	unit := func(
		id string, required bool, produces []record.Type, rels []record.Rel,
		permissions ...string,
	) sdk.UnitKind {
		return sdk.UnitKind{
			ID: id, SubScope: subScopeTenant, Required: required, Produces: produces,
			Relationships: rels, Permissions: permissions,
		}
	}
	permissions := []record.Rel{record.RelHasPermission}
	return []sdk.UnitKind{
		unit(UnitApplications, true, directoryTypes,
			[]record.Rel{record.RelOwnedBy, record.RelFederatedWith}, permissionApplications),
		unit(UnitServicePrincipals, true, directoryTypes,
			[]record.Rel{record.RelInstanceOf, record.RelOwnedBy}, permissionApplications),
		unit(UnitAppPermissions, true, relationshipTypes, permissions, permissionApplications),
		unit(UnitDirectoryRoles, false, relationshipTypes, permissions,
			permissionRoles, permissionApplications),
		unit(UnitDelegatedGrants, false, relationshipTypes, permissions,
			permissionDelegatedGrants, permissionApplications),
		unit(UnitAgentBlueprints, false, directoryTypes,
			[]record.Rel{record.RelOwnedBy, record.RelFederatedWith, record.RelInstanceOf},
			permissionBlueprints, permissionBlueprintPrincipal, permissionApplications),
		unit(UnitAgentIdentities, false, agentTypes,
			[]record.Rel{record.RelInstanceOf, record.RelOwnedBy}, permissionAgentIdentities),
		unit(UnitAgentUsers, false, agentTypes,
			[]record.Rel{record.RelAuthenticatesVia, record.RelOwnedBy}, permissionUsers),
		unit(UnitSignInActivity, false, usageTypes, nil,
			permissionAuditLog, permissionApplications),
		unit(UnitCredentialActivity, false, usageTypes, nil, permissionAuditLog),
	}
}

// probe is a request that Check sends, and the application permission that the
// request needs.
type probe struct {
	path, permission string
	// pick says that Check also reads details of one object from the list.
	pick bool
}

// Check reads one item where Microsoft Graph documents $top for the list. The
// role and delegated grant lists do not document it.
var (
	probeApplications = probe{
		path: "/v1.0/applications?$select=id&$top=1", permission: permissionApplications,
	}
	probePrincipals = probe{
		path:       "/v1.0/servicePrincipals?$select=id&$top=1",
		permission: permissionApplications,
	}
	probeRoleDefinitions = probe{
		path: "/beta/roleManagement/directory/roleDefinitions", permission: permissionRoles,
	}
	probeRoleAssignments = probe{
		path: "/v1.0/roleManagement/directory/roleAssignments", permission: permissionRoles,
	}
	probeDelegatedGrants = probe{
		path: "/v1.0/oauth2PermissionGrants", permission: permissionDelegatedGrants,
	}
	probeBlueprints = probe{
		path: agentBlueprintsPath + "?$select=id&$top=1", permission: permissionBlueprints,
		pick: true,
	}
	probeBlueprintPrincipals = probe{
		path:       blueprintPrincipalsPath + "?$select=id&$top=1",
		permission: permissionBlueprintPrincipal, pick: true,
	}
	probeAgentIdentities = probe{
		path:       agentIdentitiesPath + "?$select=id&$top=1",
		permission: permissionAgentIdentities, pick: true,
	}
	probeAgentUsers = probe{
		path:       agentUsersPath + "?$select=id,identityParentId&$top=1",
		permission: permissionUsers,
	}
	probePrincipalActivity = probe{
		path: principalActivityPath + "?$top=1", permission: permissionAuditLog,
	}
	probeCredentialReport = probe{
		path:       "/beta/reports/appCredentialSignInActivities?$top=1",
		permission: permissionAuditLog,
	}
)

// unitPlan sets the order of the units. Check sends each unit's probes, one for
// each list without which a scan cannot complete the unit.
var unitPlan = []struct {
	id        string
	enumerate func(*scan) error
	probes    []probe
}{
	{UnitApplications, (*scan).applications, []probe{probeApplications}},
	{UnitServicePrincipals, (*scan).servicePrincipalUnit, []probe{probePrincipals}},
	{UnitAppPermissions, (*scan).appPermissions, []probe{probePrincipals}},
	{
		UnitDirectoryRoles, (*scan).directoryRoles,
		[]probe{probePrincipals, probeRoleDefinitions, probeRoleAssignments},
	},
	{
		UnitDelegatedGrants, (*scan).delegatedGrants,
		// A grant names its resource, which is a service principal.
		[]probe{probeDelegatedGrants, probePrincipals},
	},
	{
		UnitAgentBlueprints, (*scan).agentBlueprints,
		[]probe{probeBlueprints, probeBlueprintPrincipals},
	},
	{UnitAgentIdentities, (*scan).agentIdentities, []probe{probeAgentIdentities}},
	{UnitAgentUsers, (*scan).agentUsers, []probe{probeAgentUsers}},
	{
		UnitSignInActivity, (*scan).signInActivity,
		[]probe{probePrincipals, probePrincipalActivity},
	},
	{
		// The sign-in report tells whether the tenant has usage data at all.
		UnitCredentialActivity, (*scan).credentialActivity,
		[]probe{probePrincipalActivity, probeCredentialReport},
	},
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeTenant)
}

// Discover implements sdk.Connector.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	if err := checkTenant(req.Config); err != nil {
		return err
	}
	s := &scan{
		Run:   fetch.Run{Ctx: ctx, Emit: emit, Cause: cause},
		graph: c.graph(req),
		// Use lower case, like the Azure connector. Both then build the same
		// key for an object, so that Azure roles link to the identity from
		// Entra ID.
		tenant:    strings.ToLower(req.Config[configTenantID]),
		now:       c.now().UTC(),
		resources: map[guid]resource{},
	}
	requested := map[record.Unit]bool{}
	for _, unit := range req.Scope {
		requested[unit] = true
	}
	for _, step := range unitPlan {
		if !requested[instance(step.id)] {
			continue
		}
		err := s.Unit(instance(step.id), func() error { return step.enumerate(s) })
		if err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It reads the first page of each list that a
// unit needs and, for AI agents, what a scan reads of one object in a list. It
// reports whether Graph allowed it.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	if err := checkTenant(req.Config); err != nil {
		return nil, err
	}
	return c.check(ctx, req)
}

// answer is what Graph replied to a probe.
type answer struct {
	err   error
	empty bool
	// withheld says that Graph served the list but left out what a scan needs.
	withheld bool
	// picked is an object from the list, for a probe that picks one.
	picked guid
	// cutShort says that Check stopped looking for an object before the list ended.
	cutShort bool
}

// maxPickPages limits how far Check looks for an object, as Graph may send an
// empty page before a full one.
const maxPickPages = 5

var errSeenEnough = errors.New("seen enough of the list")

type listedObject struct {
	ID               guid `json:"id"`
	IdentityParentID guid `json:"identityParentId"`
}

// pickable returns the ID of the first object whose own address can be built,
// or "". "." and ".." would change the address even when escaped.
func pickable(objects []listedObject) guid {
	for _, object := range objects {
		if object.ID != "" && object.ID != "." && object.ID != ".." {
			return object.ID
		}
	}
	return ""
}

func ask(ctx context.Context, g *graph, p probe) answer {
	var a answer
	number := 0
	err := g.pages(ctx, p.path, func(page []json.RawMessage) error {
		number++
		return a.take(p, page, number)
	})
	if !errors.Is(err, errSeenEnough) {
		a.err = err
	}
	return a
}

// take notes what one page of a probe's list shows. It returns errSeenEnough
// when Check needs no further page.
func (a *answer) take(p probe, page []json.RawMessage, number int) error {
	objects, err := decodeAll[listedObject](page)
	if err != nil {
		return err
	}
	if number == 1 {
		a.takeFirst(p, objects)
	}
	if p.pick {
		a.picked = pickable(objects)
		a.cutShort = a.picked == "" && number == maxPickPages
		if a.picked == "" && !a.cutShort {
			return nil
		}
	}
	return errSeenEnough
}

func (a *answer) takeFirst(p probe, objects []listedObject) {
	a.empty = len(objects) == 0
	// Without User.Read.All, Graph lists agent users without their parent.
	a.withheld = p == probeAgentUsers && !a.empty && objects[0].IdentityParentID == ""
}

func (c *Connector) check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	g := c.graph(req)
	// Units share some lists, so each request is sent only once.
	answers := map[probe]answer{}
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		for _, p := range step.probes {
			if _, sent := answers[p]; !sent {
				answers[p] = ask(ctx, g, p)
			}
		}
		prediction := predict(instance(step.id), step.probes, answers)
		prediction = tryReads(ctx, g, prediction, objectReads[step.id], answers)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, prediction)
	}
	return predictions, nil
}

// predict combines the answers to a unit's probes. A refusal outweighs any
// other failure, because the user can fix it.
func predict(unit record.Unit, probes []probe, answers map[probe]answer) sdk.Prediction {
	missing, failed := refusals(probes, answers)
	insufficient := sdk.Prediction{Unit: unit, Access: sdk.AccessInsufficient}
	undetermined := sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined}
	switch {
	case fetch.HasStatus(failed, http.StatusUnauthorized):
		insufficient.Detail = "Microsoft Graph did not accept the access token: check the " +
			"credential and the tenant ID"
		return insufficient
	case len(missing) > 0:
		insufficient.Detail = "grant the application permission " + strings.Join(missing, " and ")
		return insufficient
	case failed != nil:
		undetermined.Detail = failed.Error()
		return undetermined
	case slices.Contains(probes, probePrincipalActivity) && answers[probePrincipalActivity].empty:
		// The reports also need a licence, and are empty without it.
		undetermined.Detail = "the permission is granted but the sign-in activity report " +
			"holds no data; it needs a Microsoft Entra ID P1 or P2 licence"
		return undetermined
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	}
}

// refusals returns the permissions that Graph refused for the probes, and one
// other error if there was any, preferably a refused token.
func refusals(probes []probe, answers map[probe]answer) (missing []string, failed error) {
	for _, p := range probes {
		err := answers[p].err
		switch {
		case fetch.HasStatus(err, http.StatusForbidden), answers[p].withheld:
			if !slices.Contains(missing, p.permission) {
				missing = append(missing, p.permission)
			}
		case err != nil && !fetch.HasStatus(failed, http.StatusUnauthorized):
			failed = err
		}
	}
	return missing, failed
}
