package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	types := typeFilter{base: odataApplication, unknown: map[string]int{}}
	// Each page's records are emitted before the next page is read.
	err := s.graph.pages(s.Ctx, path, func(page []json.RawMessage) error {
		apps, err := decodeAll[application](page)
		if err != nil {
			return err
		}
		apps = slices.DeleteFunc(apps, func(app application) bool {
			return types.otherUnit(app.ODataType)
		})
		return inListed(s, listing[application]{UnitApplications, apps, applicationPath},
			s.applicationDetails, s.application)
	})
	if err != nil {
		return err
	}
	return s.warnUnknownTypes(UnitApplications, types.unknown)
}

// typeFilter picks what a general list's unit records. Graph may leave out the
// type of an object of the base type, or name it.
type typeFilter struct {
	base string
	// unknown counts the objects of each derived type that no unit knows.
	unknown map[string]int
}

// otherUnit reports whether an agent unit records objects of this type. An
// unknown derived type is still an object of the base type, and no other unit
// reads it, so leaving it out would lose it.
func (f typeFilter) otherUnit(odataType string) bool {
	switch odataType {
	case "", f.base:
		return false
	case odataAgentBlueprint, odataAgentIdentity, odataAgentBlueprintPrincipal:
		return true
	default:
		f.unknown[odataType]++
		return false
	}
}

func (s *scan) warnUnknownTypes(unitID string, unknown map[string]int) error {
	for _, odataType := range slices.Sorted(maps.Keys(unknown)) {
		err := s.Warn(record.Warning{
			Code: "unknown_object_type", Unit: instance(unitID), Count: unknown[odataType],
			Message: fmt.Sprintf("microsoft graph returned objects of type %s, which ilune "+
				"does not know, so they are recorded like any other object in this area",
				odataType),
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func applicationPath(app application) string {
	return "applications/" + string(app.ID)
}

type applicationDetails struct {
	owners []owner
	trusts []federatedCredential
}

func (s *scan) applicationDetails(
	ctx context.Context, app application,
) (applicationDetails, error) {
	owners, err := collect[owner](ctx, s.graph, relatedPath(applicationPath(app), "owners"))
	if err != nil {
		return applicationDetails{}, err
	}
	trusts, err := s.graph.federatedCredentials(ctx, applicationPath(app))
	return applicationDetails{owners: owners, trusts: trusts}, err
}

func (g *graph) federatedCredentials(
	ctx context.Context, applicationPath string,
) ([]federatedCredential, error) {
	path := "/v1.0/" + applicationPath + "/federatedIdentityCredentials"
	return collect[federatedCredential](ctx, g, path)
}

func (s *scan) application(app application, details applicationDetails) error {
	unit := instance(UnitApplications)
	key := appKey(app.AppID)
	attrs := attributes("object_id", string(app.ID), "app_id", string(app.AppID),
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
	err = s.credentials(unit, holder, appCredentialPrefix(app.AppID),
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
			Key:  "entra-fic:" + string(app.AppID) + "/" + string(fic.ID),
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

func appCredentialPrefix(appID guid) string {
	return "entra-credential:" + string(appID) + "/"
}

func (s *scan) principalCredentialPrefix(objectID guid) string {
	return s.scoped("entra-credential", string(objectID)+"/")
}

// credentialRecordKey lower-cases the key ID, because a credential and its usage
// come from different endpoints, and their keys must match.
func credentialRecordKey(prefix, keyID string) string {
	return strings.ToLower(prefix + keyID)
}

// credentials emits the credential metadata of an application or service
// principal. Secret values are never part of the Graph response types.
func (s *scan) credentials(
	unit record.Unit, holder record.Ref, keyPrefix string,
	passwords []passwordCredential, keys []keyCredential,
) error {
	for _, password := range passwords {
		err := s.credential(record.Credential{
			Key:         credentialRecordKey(keyPrefix, password.KeyID),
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
			Key:    credentialRecordKey(keyPrefix, key.KeyID),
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
	unit record.Unit, fromKey string, objectID guid, people []owner, as accountability,
) error {
	for _, o := range people {
		err := s.relationship(record.Relationship{
			Key:        s.scoped(as.namespace, string(objectID)+"/"+string(o.ID)),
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
	types := typeFilter{base: odataServicePrincipal, unknown: map[string]int{}}
	principals = slices.DeleteFunc(slices.Clone(principals), func(sp servicePrincipal) bool {
		return types.otherUnit(sp.ODataType)
	})
	owners := func(ctx context.Context, sp servicePrincipal) ([]owner, error) {
		return collect[owner](ctx, s.graph, relatedPath(principalPath(sp), "owners"))
	}
	objects := listing[servicePrincipal]{UnitServicePrincipals, principals, principalPath}
	if err := inListed(s, objects, owners, s.servicePrincipal); err != nil {
		return err
	}
	return s.warnUnknownTypes(UnitServicePrincipals, types.unknown)
}

func principalPath(sp servicePrincipal) string {
	return "servicePrincipals/" + string(sp.ID)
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
		Attributes: attributes("object_id", string(sp.ID), "app_id", string(sp.AppID),
			"service_principal_type", sp.ServicePrincipalType,
			"owner_tenant_id", string(sp.AppOwnerOrganizationID)),
	})
	if err != nil {
		return err
	}
	holder := record.Ref{Key: key, RefKind: record.RefIdentity}
	err = s.credentials(unit, holder, s.principalCredentialPrefix(sp.ID),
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
	unit record.Unit, objectID, appID guid, appName, appDefinedIn string,
) error {
	return s.relationship(record.Relationship{
		Key:        s.scoped("entra-instance", string(objectID)),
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
func (s *scan) definedIn(ownerTenant guid) string {
	switch ownerTenant {
	case "":
		return "unknown"
	case guid(s.tenant):
		return "this_tenant"
	default:
		return "another_tenant"
	}
}

func (s *scan) origin(ownerTenant guid) record.Origin {
	switch {
	case ownerTenant == "":
		return record.OriginUnknown
	case ownerTenant == guid(s.tenant):
		return record.OriginInternal
	case slices.Contains(microsoftTenants, ownerTenant):
		return record.OriginPlatform
	default:
		return record.OriginThirdParty
	}
}

// ---------------------------------------------------------------------------
// directory_roles
// ---------------------------------------------------------------------------

func (s *scan) directoryRoles() error {
	principals, err := s.servicePrincipals()
	if err != nil {
		return err
	}
	isPrincipal := map[guid]bool{}
	for _, sp := range principals {
		isPrincipal[sp.ID] = true
	}
	// Only the beta endpoint has isPrivileged, which is how Microsoft marks
	// privileged roles.
	definitions := map[guid]roleDefinition{}
	err = list(s, "/beta/roleManagement/directory/roleDefinitions?$select=id,displayName,isPrivileged",
		func(definition roleDefinition) error {
			definitions[definition.ID] = definition
			return nil
		})
	if err != nil {
		return err
	}
	unknown := map[guid]int{}
	err = list(s, "/v1.0/roleManagement/directory/roleAssignments",
		func(assignment roleAssignment) error {
			if !isPrincipal[assignment.PrincipalID] {
				return nil
			}
			return s.roleGrant(assignment, definitions, unknown)
		})
	if err != nil {
		return err
	}
	warning := record.Warning{Code: "role_definition_unknown", Unit: instance(UnitDirectoryRoles)}
	return s.warnPerObject(warning, unknown, "the role definitions that microsoft graph listed "+
		"do not hold role %s, so its assignments lack its name and whether it is privileged")
}

// roleGrant records an assignment. A role that the definition list does not
// hold is counted in unknown, and whether it is privileged is left out.
func (s *scan) roleGrant(
	assignment roleAssignment, definitions map[guid]roleDefinition, unknown map[guid]int,
) error {
	scopeKey := "entra-scope:" + s.tenant + string(assignment.DirectoryScopeID)
	scopeName := string(assignment.DirectoryScopeID)
	if assignment.DirectoryScopeID == rootDirectoryScope {
		scopeKey = "entra-scope:" + s.tenant
		scopeName = directoryScopeDisplayName
	}
	definition, found := definitions[assignment.RoleDefinitionID]
	attributes := map[string]any{
		"grant": record.Ref{
			Key:     "entra-role:" + string(assignment.RoleDefinitionID),
			RefKind: record.RefDefinition, DisplayName: definition.DisplayName,
		},
		"grant_kind": "role",
	}
	if found {
		attributes["privileged"] = definition.IsPrivileged
	} else {
		unknown[assignment.RoleDefinitionID]++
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
		Attributes: attributes,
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
	seen := map[guid]bool{}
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
	prefix := appCredentialPrefix(activity.AppID)
	if activity.CredentialOrigin == originServicePrincipal {
		prefix = s.principalCredentialPrefix(activity.ServicePrincipalObjectID)
	}
	return credentialRecordKey(prefix, activity.KeyID)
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
