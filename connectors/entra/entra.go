// Package entra is the Ilune connector for Microsoft Entra ID. It reads
// applications, service principals and their credentials, owners, trusts,
// grants and sign-in activity from Microsoft Graph, with read-only calls.
package entra

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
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
			[]record.Rel{record.RelOwnedBy, record.RelFederatedWith}, "Application.Read.All"),
		unit(UnitServicePrincipals, true, directoryTypes,
			[]record.Rel{record.RelInstanceOf, record.RelOwnedBy}, "Application.Read.All"),
		unit(UnitAppPermissions, true, relationshipTypes, permissions, "Application.Read.All"),
		unit(UnitDirectoryRoles, false, relationshipTypes, permissions,
			"RoleManagement.Read.Directory"),
		unit(UnitDelegatedGrants, false, relationshipTypes, permissions,
			"DelegatedPermissionGrant.Read.All"),
		unit(UnitAgentBlueprints, false, directoryTypes,
			[]record.Rel{record.RelOwnedBy, record.RelFederatedWith, record.RelInstanceOf},
			"AgentIdentityBlueprint.Read.All", "AgentIdentityBlueprintPrincipal.Read.All"),
		unit(UnitAgentIdentities, false, agentTypes,
			[]record.Rel{record.RelInstanceOf, record.RelOwnedBy}, "AgentIdentity.Read.All"),
		unit(UnitAgentUsers, false, agentTypes,
			[]record.Rel{record.RelAuthenticatesVia, record.RelOwnedBy}, "User.Read.All"),
		unit(UnitSignInActivity, false, usageTypes, nil, "AuditLog.Read.All"),
		unit(UnitCredentialActivity, false, usageTypes, nil, "AuditLog.Read.All"),
	}
}

// unitPlan sets the order of the units. Check sends each unit's probe request
// to see whether the unit can be read.
var unitPlan = []struct {
	id        string
	enumerate func(*scan) error
	probe     string
}{
	{UnitApplications, (*scan).applications, "/v1.0/applications?$select=id"},
	{UnitServicePrincipals, (*scan).servicePrincipalUnit, "/v1.0/servicePrincipals?$select=id"},
	{UnitAppPermissions, (*scan).appPermissions, "/v1.0/servicePrincipals?$select=id"},
	{UnitDirectoryRoles, (*scan).directoryRoles, "/v1.0/roleManagement/directory/roleAssignments"},
	{UnitDelegatedGrants, (*scan).delegatedGrants, "/v1.0/oauth2PermissionGrants"},
	{UnitAgentBlueprints, (*scan).agentBlueprints, agentBlueprintsPath + "?$select=id"},
	{UnitAgentIdentities, (*scan).agentIdentities, agentIdentitiesPath + "?$select=id"},
	{UnitAgentUsers, (*scan).agentUsers, agentUsersPath + "?$select=id"},
	{UnitSignInActivity, (*scan).signInActivity, "/beta/reports/servicePrincipalSignInActivities"},
	{
		UnitCredentialActivity, (*scan).credentialActivity,
		"/beta/reports/appCredentialSignInActivities",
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
		resources: map[string]resource{},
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

// Check implements sdk.Connector. It reads the first page each unit needs and
// reports whether Graph allowed it.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	if err := checkTenant(req.Config); err != nil {
		return nil, err
	}
	return c.check(ctx, req)
}

func (c *Connector) check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	g := c.graph(req)
	permissions := map[string][]string{}
	for _, unit := range units() {
		permissions[unit.ID] = unit.Permissions
	}
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		var page struct{}
		err := g.object(ctx, step.probe, &page)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		prediction := predict(instance(step.id), err, permissions[step.id])
		if err == nil && (step.id == UnitSignInActivity || step.id == UnitCredentialActivity) {
			prediction = predictUsage(ctx, g, prediction, permissions[step.id])
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		predictions = append(predictions, prediction)
	}
	return predictions, nil
}

// predictUsage checks that the tenant has usage data, because the reports also
// need a licence. If the report is refused, the advice names permissions.
func predictUsage(
	ctx context.Context, g *graph, readable sdk.Prediction, permissions []string,
) sdk.Prediction {
	var page struct {
		Value []json.RawMessage `json:"value"`
	}
	if err := g.object(ctx, principalActivityPath+"?$top=1", &page); err != nil {
		return predict(readable.Unit, err, permissions)
	}
	if len(page.Value) > 0 {
		return readable
	}
	return sdk.Prediction{
		Unit: readable.Unit, Access: sdk.AccessUndetermined,
		Detail: "the permission is granted but the sign-in activity report holds no data; " +
			"it needs a Microsoft Entra ID P1 or P2 licence",
	}
}

func predict(unit record.Unit, err error, permissions []string) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Microsoft Graph did not accept the access token: check the credential and " +
				"the tenant ID",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "grant the application permission " + strings.Join(permissions, " and "),
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
