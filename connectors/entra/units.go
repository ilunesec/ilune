package entra

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// usageWindow is unspecified, because Microsoft does not document how far back
// its sign-in reports go.
const usageWindow = "unspecified"

const usageBasisSignIn = "sign_in"

// ---------------------------------------------------------------------------
// applications
// ---------------------------------------------------------------------------

func (s *scan) applications() error {
	const path = "/v1.0/applications?$select=id,appId,displayName,createdDateTime," +
		"signInAudience,publisherDomain,isDisabled,passwordCredentials,keyCredentials"
	// Each page's records are emitted before the next page is read.
	return s.graph.pages(s.Ctx, path, func(page []json.RawMessage) error {
		apps, err := decodeAll[application](page)
		if err != nil {
			return err
		}
		// Derived types, such as agent identity blueprints, belong to other units.
		apps = slices.DeleteFunc(apps, func(app application) bool { return app.ODataType != "" })
		return inChunks(s, apps, s.applicationDetails, s.application)
	})
}

type applicationDetails struct {
	owners []owner
	trusts []federatedCredential
}

func (s *scan) applicationDetails(
	ctx context.Context, app application,
) (applicationDetails, error) {
	owners, err := collect[owner](ctx, s.graph, relatedPath("applications/"+app.ID, "owners"))
	if err != nil {
		return applicationDetails{}, err
	}
	path := "/v1.0/applications/" + app.ID + "/federatedIdentityCredentials"
	trusts, err := collect[federatedCredential](ctx, s.graph, path)
	return applicationDetails{owners: owners, trusts: trusts}, err
}

func (s *scan) application(app application, details applicationDetails) error {
	unit := instance(UnitApplications)
	key := appKey(app.AppID)
	attrs := attributes("object_id", app.ID, "app_id", app.AppID,
		"sign_in_audience", app.SignInAudience, "publisher_domain", app.PublisherDomain)
	// An application cannot sign in to its own tenant without a service
	// principal.
	_, has, known := s.principalOf(app.AppID)
	if known {
		attrs["has_service_principal"] = has
	}
	if err := s.warnUnknownPrincipals(known); err != nil {
		return err
	}
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kindApplication,
		Category:    record.CategoryApplication,
		DisplayName: app.DisplayName,
		SourceState: disabledState(app.IsDisabled),
		Origin:      record.OriginInternal,
		CreatedAt:   app.CreatedDateTime,
		Attributes:  attrs,
	})
	if err != nil {
		return err
	}
	holder := record.Ref{Key: key, RefKind: record.RefIdentity}
	err = s.credentials(unit, holder, "entra-credential:"+app.AppID+"/",
		app.PasswordCredentials, app.KeyCredentials)
	if err != nil {
		return err
	}
	if err := s.ownedBy(unit, key, app.ID, details.owners, asOwner); err != nil {
		return err
	}
	return s.trusts(unit, app, details.trusts)
}

func disabledState(isDisabled *bool) record.SourceState {
	switch {
	case isDisabled == nil:
		return record.SourceStateUnknown
	case *isDisabled:
		return record.SourceStateDisabled
	default:
		return record.SourceStateEnabled
	}
}

func (s *scan) trusts(unit record.Unit, app application, trusts []federatedCredential) error {
	for _, fic := range trusts {
		trust := record.Relationship{
			Key:  "entra-fic:" + app.AppID + "/" + fic.ID,
			Unit: unit,
			Rel:  record.RelFederatedWith,
			From: record.Ref{Key: appKey(app.AppID)},
			To: record.Ref{
				Key:     "oidc-subject:" + fic.Issuer + "|" + fic.Subject,
				RefKind: record.RefExternalSubject,
			},
			Attributes: attributes("issuer", fic.Issuer, "subject", fic.Subject),
		}
		if len(fic.Audiences) > 0 {
			trust.Attributes["audiences"] = fic.Audiences
		}
		if err := s.relationship(trust); err != nil {
			return err
		}
	}
	return nil
}

// credentials emits the credential metadata of an application or service
// principal. Secret values are never part of the Graph response types.
func (s *scan) credentials(
	unit record.Unit, holder record.Ref, keyPrefix string,
	passwords []passwordCredential, keys []keyCredential,
) error {
	for _, password := range passwords {
		err := s.credential(record.Credential{
			Key:         keyPrefix + password.KeyID,
			Unit:        unit,
			Kind:        record.CredentialSecret,
			Holder:      holder,
			Expiry:      expiry(password.EndDateTime),
			State:       credentialState(password.StartDateTime, password.EndDateTime, s.now),
			Identifiers: attributesOfStrings("key_id", password.KeyID),
			Attributes:  validFrom(password.StartDateTime),
		})
		if err != nil {
			return err
		}
	}
	for _, key := range keys {
		attrs := validFrom(key.StartDateTime)
		if key.Usage != "" {
			if attrs == nil {
				attrs = map[string]any{}
			}
			attrs["key_usage"] = key.Usage
		}
		err := s.credential(record.Credential{
			Key:    keyPrefix + key.KeyID,
			Unit:   unit,
			Kind:   credentialKind(key),
			Holder: holder,
			Expiry: expiry(key.EndDateTime),
			State:  credentialState(key.StartDateTime, key.EndDateTime, s.now),
			Identifiers: attributesOfStrings("key_id", key.KeyID,
				"thumbprint", certificateThumbprint(key)),
			Attributes: attrs,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func attributesOfStrings(pairs ...string) map[string]string {
	values := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			values[pairs[i]] = pairs[i+1]
		}
	}
	return values
}

// relatedPath returns the path that lists an object's owners or sponsors.
func relatedPath(objectPath, relation string) string {
	return "/v1.0/" + objectPath + "/" + relation +
		"?$select=id,displayName,userPrincipalName,accountEnabled"
}

// accountability says whether an accountable person is an owner or a sponsor.
type accountability struct {
	namespace string
	basis     string
}

var (
	asOwner   = accountability{namespace: "entra-owned-by", basis: "owner"}
	asSponsor = accountability{namespace: "entra-sponsor", basis: "sponsor"}
)

// ownedBy records each owner or sponsor of an object with an owned_by
// relationship.
func (s *scan) ownedBy(
	unit record.Unit, fromKey, objectID string, people []owner, as accountability,
) error {
	for _, o := range people {
		err := s.relationship(record.Relationship{
			Key:        s.scoped(as.namespace, objectID+"/"+o.ID),
			Unit:       unit,
			Rel:        record.RelOwnedBy,
			From:       record.Ref{Key: fromKey},
			To:         s.ownerRef(o),
			Attributes: map[string]any{"basis": as.basis},
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) ownerRef(o owner) record.Ref {
	switch o.ODataType {
	case odataUser:
		return record.Ref{
			Key:          s.objectKey(o.ID),
			RefKind:      record.RefHuman,
			DisplayName:  o.DisplayName,
			Contact:      o.UserPrincipalName,
			AccountState: accountState(o.AccountEnabled),
		}
	case odataGroup:
		return record.Ref{
			Key: s.objectKey(o.ID), RefKind: record.RefGroup, DisplayName: o.DisplayName,
		}
	default:
		return record.Ref{
			Key: s.objectKey(o.ID), RefKind: record.RefIdentity, DisplayName: o.DisplayName,
		}
	}
}

// accountState returns the state of a user's account, or "" if Graph did not
// say. A deleted user should no longer be listed as owner or sponsor, so the
// owner_gone finding covers that case.
func accountState(enabled *bool) record.AccountState {
	switch {
	case enabled == nil:
		return ""
	case *enabled:
		return record.AccountEnabled
	default:
		return record.AccountDisabled
	}
}

// ---------------------------------------------------------------------------
// service_principals
// ---------------------------------------------------------------------------

func (s *scan) servicePrincipalUnit() error {
	principals, err := s.servicePrincipals()
	if err != nil {
		return err
	}
	// Derived types, such as agent identities, belong to the agent units.
	principals = slices.DeleteFunc(slices.Clone(principals), func(sp servicePrincipal) bool {
		return sp.ODataType != ""
	})
	owners := func(ctx context.Context, sp servicePrincipal) ([]owner, error) {
		return collect[owner](ctx, s.graph, relatedPath("servicePrincipals/"+sp.ID, "owners"))
	}
	return inChunks(s, principals, owners, s.servicePrincipal)
}

func (s *scan) servicePrincipal(sp servicePrincipal, owners []owner) error {
	unit := instance(UnitServicePrincipals)
	key := s.objectKey(sp.ID)
	kind := kindServicePrincipal
	if sp.ServicePrincipalType == typeManagedIdentity {
		kind = kindManagedIdentity
	}
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kind,
		Category:    record.CategoryWorkload,
		DisplayName: sp.DisplayName,
		SourceState: enabledState(sp.AccountEnabled),
		Origin:      s.origin(sp.AppOwnerOrganizationID),
		Attributes: attributes("object_id", sp.ID, "app_id", sp.AppID,
			"service_principal_type", sp.ServicePrincipalType,
			"owner_tenant_id", sp.AppOwnerOrganizationID),
	})
	if err != nil {
		return err
	}
	holder := record.Ref{Key: key, RefKind: record.RefIdentity}
	err = s.credentials(unit, holder, s.scoped("entra-credential", sp.ID+"/"),
		sp.PasswordCredentials, sp.KeyCredentials)
	if err != nil {
		return err
	}
	if sp.ServicePrincipalType == typeApplication && sp.AppID != "" {
		err := s.instanceOf(unit, sp.ID, sp.AppID, sp.DisplayName,
			s.definedIn(sp.AppOwnerOrganizationID))
		if err != nil {
			return err
		}
	}
	return s.ownedBy(unit, key, sp.ID, owners, asOwner)
}

// instanceOf links a service principal to the application or agent blueprint
// that it was created from.
func (s *scan) instanceOf(
	unit record.Unit, objectID, appID, appName, appDefinedIn string,
) error {
	return s.relationship(record.Relationship{
		Key:        s.scoped("entra-instance", objectID),
		Unit:       unit,
		Rel:        record.RelInstanceOf,
		From:       record.Ref{Key: s.objectKey(objectID)},
		To:         record.Ref{Key: appKey(appID), RefKind: record.RefIdentity, DisplayName: appName},
		Attributes: map[string]any{"app_defined_in": appDefinedIn},
	})
}

func enabledState(accountEnabled *bool) record.SourceState {
	switch {
	case accountEnabled == nil:
		return record.SourceStateUnknown
	case *accountEnabled:
		return record.SourceStateEnabled
	default:
		return record.SourceStateDisabled
	}
}

// definedIn says whether the application is registered in this tenant or
// another, so that another tenant's application does not look like a missing
// one.
func (s *scan) definedIn(ownerTenant string) string {
	switch strings.ToLower(ownerTenant) {
	case "":
		return "unknown"
	case s.tenant:
		return "this_tenant"
	default:
		return "another_tenant"
	}
}

func (s *scan) origin(ownerTenant string) record.Origin {
	switch {
	case ownerTenant == "":
		return record.OriginUnknown
	case strings.EqualFold(ownerTenant, s.tenant):
		return record.OriginInternal
	case slices.Contains(microsoftTenants, strings.ToLower(ownerTenant)):
		return record.OriginPlatform
	default:
		return record.OriginThirdParty
	}
}

// ---------------------------------------------------------------------------
// app_permissions
// ---------------------------------------------------------------------------

func (s *scan) appPermissions() error {
	principals, err := s.servicePrincipals()
	if err != nil {
		return err
	}
	assignments := func(ctx context.Context, sp servicePrincipal) ([]appRoleAssignment, error) {
		path := "/v1.0/servicePrincipals/" + sp.ID + "/appRoleAssignments"
		return collect[appRoleAssignment](ctx, s.graph, path)
	}
	return inChunks(s, principals, assignments,
		func(sp servicePrincipal, granted []appRoleAssignment) error {
			for _, assignment := range granted {
				if err := s.appRoleGrant(sp, assignment); err != nil {
					return err
				}
			}
			return nil
		})
}

func (s *scan) appRoleGrant(sp servicePrincipal, assignment appRoleAssignment) error {
	res, err := s.resource(assignment.ResourceID)
	if err != nil {
		return err
	}
	name := roleName(res, assignment.AppRoleID)
	return s.relationship(record.Relationship{
		Key:  s.scoped("entra-approle-assignment", assignment.ID),
		Unit: instance(UnitAppPermissions),
		Rel:  record.RelHasPermission,
		From: record.Ref{Key: s.objectKey(sp.ID)},
		To: record.Ref{
			Key: s.objectKey(assignment.ResourceID), RefKind: record.RefIdentity,
			DisplayName: assignment.ResourceDisplayName,
		},
		Attributes: map[string]any{
			"grant": record.Ref{
				Key:     "entra-approle:" + res.AppID + "/" + assignment.AppRoleID,
				RefKind: record.RefDefinition, DisplayName: name,
			},
			"grant_kind": "application_permission",
			"privileged": privileged(res.AppID, name),
		},
	})
}

func roleName(res resource, appRoleID string) string {
	if appRoleID == defaultAccessRoleID {
		return "default access"
	}
	for _, role := range res.AppRoles {
		if role.ID == appRoleID {
			return role.Value
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// directory_roles
// ---------------------------------------------------------------------------

func (s *scan) directoryRoles() error {
	principals, err := s.servicePrincipals()
	if err != nil {
		return err
	}
	isPrincipal := map[string]bool{}
	for _, sp := range principals {
		isPrincipal[sp.ID] = true
	}
	// Only the beta endpoint has isPrivileged, which is how Microsoft marks
	// privileged roles.
	definitions := map[string]roleDefinition{}
	err = list(s, "/beta/roleManagement/directory/roleDefinitions?$select=id,displayName,isPrivileged",
		func(definition roleDefinition) error {
			definitions[definition.ID] = definition
			return nil
		})
	if err != nil {
		return err
	}
	return list(s, "/v1.0/roleManagement/directory/roleAssignments",
		func(assignment roleAssignment) error {
			if !isPrincipal[assignment.PrincipalID] {
				return nil
			}
			return s.roleGrant(assignment, definitions[assignment.RoleDefinitionID])
		})
}

func (s *scan) roleGrant(assignment roleAssignment, definition roleDefinition) error {
	scopeKey := "entra-scope:" + s.tenant + assignment.DirectoryScopeID
	scopeName := assignment.DirectoryScopeID
	if assignment.DirectoryScopeID == rootDirectoryScope {
		scopeKey = "entra-scope:" + s.tenant
		scopeName = directoryScopeDisplayName
	}
	return s.relationship(record.Relationship{
		Key:  s.scoped("entra-role-assignment", assignment.ID),
		Unit: instance(UnitDirectoryRoles),
		Rel:  record.RelHasPermission,
		From: record.Ref{Key: s.objectKey(assignment.PrincipalID)},
		To: record.Ref{
			Key:     scopeKey,
			RefKind: record.RefResource, DisplayName: scopeName,
		},
		Attributes: map[string]any{
			"grant": record.Ref{
				Key:     "entra-role:" + assignment.RoleDefinitionID,
				RefKind: record.RefDefinition, DisplayName: definition.DisplayName,
			},
			"grant_kind": "role",
			"privileged": definition.IsPrivileged,
		},
	})
}

// ---------------------------------------------------------------------------
// delegated_grants
// ---------------------------------------------------------------------------

func (s *scan) delegatedGrants() error {
	return list(s, "/v1.0/oauth2PermissionGrants", func(grant permissionGrant) error {
		res, err := s.resource(grant.ResourceID)
		if err != nil {
			return err
		}
		scopes := strings.Fields(grant.Scope)
		attrs := map[string]any{
			"grant_kind": "delegated_permission",
			"scopes":     scopes,
			"privileged": privileged(res.AppID, scopes...),
		}
		if grant.ConsentType == consentPrincipal && grant.PrincipalID != "" {
			attrs["on_behalf_of"] = record.Ref{
				Key: s.objectKey(grant.PrincipalID), RefKind: record.RefHuman,
			}
		}
		return s.relationship(record.Relationship{
			Key:  s.scoped("entra-oauth2-grant", grant.ID),
			Unit: instance(UnitDelegatedGrants),
			Rel:  record.RelHasPermission,
			From: record.Ref{Key: s.objectKey(grant.ClientID)},
			To: record.Ref{
				Key: s.objectKey(grant.ResourceID), RefKind: record.RefIdentity,
				DisplayName: res.DisplayName,
			},
			Attributes: attrs,
		})
	})
}

// ---------------------------------------------------------------------------
// sign_in_activity and credential_activity
// ---------------------------------------------------------------------------

// errNoUsageData means the sign-in reports are empty although there are service
// principals. The reports need a Microsoft Entra ID P1 or P2 licence, so an
// empty one means there is no usage data. The unit must not be complete,
// because that would say nothing was used.
var errNoUsageData = errors.New("the sign-in activity reports hold no data; " +
	"they need a Microsoft Entra ID P1 or P2 licence")

const principalActivityPath = "/beta/reports/servicePrincipalSignInActivities"

func (s *scan) principalActivity() ([]servicePrincipalActivity, error) {
	if s.activityLoaded {
		return s.activity, s.activityErr
	}
	s.activityLoaded = true
	s.activity, s.activityErr = collect[servicePrincipalActivity](s.Ctx, s.graph,
		principalActivityPath)
	if s.activityErr == nil && len(s.activity) == 0 {
		principals, err := s.servicePrincipals()
		switch {
		case err != nil:
			s.activityErr = err
		case len(principals) > 0:
			s.activityErr = errNoUsageData
		}
	}
	return s.activity, s.activityErr
}

func (s *scan) signInActivity() error {
	if _, err := s.servicePrincipals(); err != nil {
		return err
	}
	activity, err := s.principalActivity()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, row := range activity {
		sp, found, _ := s.principalOf(row.AppID)
		if !found || seen[sp.ID] {
			continue
		}
		seen[sp.ID] = true
		err := s.usage(record.Usage{
			Key:        s.objectKey(sp.ID),
			Unit:       instance(UnitSignInActivity),
			LastUsedAt: lastSignIn(row.LastSignInActivity),
			Basis:      usageBasisSignIn,
			Window:     usageWindow,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// credentialActivity records when each credential was last used. The report has
// a row for each credential and resource, so it combines them first.
func (s *scan) credentialActivity() error {
	// Without the service principal report there are no usage reports at all,
	// and an empty credential report would mean nothing.
	if _, err := s.principalActivity(); err != nil {
		return err
	}
	latest := map[string]*time.Time{}
	err := list(s, "/beta/reports/appCredentialSignInActivities",
		func(activity credentialActivity) error {
			key := s.credentialKey(activity)
			used := lastSignIn(activity.SignInActivity)
			if previous, ok := latest[key]; !ok || later(used, previous) {
				latest[key] = used
			}
			return nil
		})
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(latest))
	for key := range latest {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		err := s.usage(record.Usage{
			Key:        key,
			Unit:       instance(UnitCredentialActivity),
			LastUsedAt: latest[key],
			Basis:      usageBasisSignIn,
			Window:     usageWindow,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// credentialKey returns the same key as the applications or service_principals
// unit gives the credential.
func (s *scan) credentialKey(activity credentialActivity) string {
	if activity.CredentialOrigin == originServicePrincipal {
		return s.scoped("entra-credential", activity.ServicePrincipalObjectID+"/"+activity.KeyID)
	}
	return "entra-credential:" + activity.AppID + "/" + activity.KeyID
}

func lastSignIn(activity *signInActivity) *time.Time {
	if activity == nil {
		return nil
	}
	return activity.LastSignInDateTime
}

func later(candidate, current *time.Time) bool {
	return candidate != nil && (current == nil || candidate.After(*current))
}
