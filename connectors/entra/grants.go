package entra

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// missingResources counts the grants recorded on each service principal that
// Graph did not find.
type missingResources map[guid]int

// warnPerObject warns once for each object that grants lack, because one object
// can have thousands of grants and an upload keeps only so many warnings.
// message takes the object's ID.
func (s *scan) warnPerObject(warning record.Warning, grants map[guid]int, message string) error {
	for _, id := range slices.Sorted(maps.Keys(grants)) {
		warning.Count = grants[id]
		warning.Message = fmt.Sprintf(message, id)
		if err := s.Warn(warning); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) warnMissingResources(unit record.Unit, missing missingResources) error {
	return s.warnPerObject(record.Warning{Code: "grant_resource_not_found", Unit: unit}, missing,
		"microsoft graph did not find the service principal %s, so grants made on it lack "+
			"what only it holds, such as a permission's name")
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
		path := "/v1.0/" + principalPath(sp) + "/appRoleAssignments"
		return collect[appRoleAssignment](ctx, s.graph, path)
	}
	objects := listing[servicePrincipal]{UnitAppPermissions, principals, principalPath}
	missing := missingResources{}
	err = inListed(s, objects, assignments,
		func(sp servicePrincipal, granted []appRoleAssignment) error {
			for _, assignment := range granted {
				if err := s.appRoleGrant(sp, assignment, missing); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil {
		return err
	}
	return s.warnMissingResources(instance(UnitAppPermissions), missing)
}

func (s *scan) appRoleGrant(
	sp servicePrincipal, assignment appRoleAssignment, missing missingResources,
) error {
	res, found, err := s.resource(assignment.ResourceID)
	if err != nil {
		return err
	}
	if !found {
		missing[assignment.ResourceID]++
	}
	return s.relationship(record.Relationship{
		Key:  s.scoped("entra-approle-assignment", assignment.ID),
		Unit: instance(UnitAppPermissions),
		Rel:  record.RelHasPermission,
		From: record.Ref{Key: s.objectKey(sp.ID)},
		To: record.Ref{
			Key: s.objectKey(assignment.ResourceID), RefKind: record.RefIdentity,
			DisplayName: assignment.ResourceDisplayName,
		},
		Attributes: appRoleAttributes(res, assignment.AppRoleID),
	})
}

// appRoleAttributes describes an app role grant. What the resource does not say
// is left out, because a value would be a guess.
func appRoleAttributes(res resource, appRoleID guid) map[string]any {
	name := roleName(res, appRoleID)
	attributes := map[string]any{"grant_kind": "application_permission"}
	if res.AppID != "" {
		attributes["grant"] = record.Ref{
			Key:     "entra-approle:" + string(res.AppID) + "/" + string(appRoleID),
			RefKind: record.RefDefinition, DisplayName: name,
		}
	}
	// Without the name, only an API with no privileged permissions is certain.
	unlistedAPI := res.AppID != "" && len(privilegedPermissions[res.AppID]) == 0
	if name != "" || unlistedAPI {
		attributes["privileged"] = privileged(res.AppID, name)
	}
	return attributes
}

func roleName(res resource, appRoleID guid) string {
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
// delegated_grants
// ---------------------------------------------------------------------------

func (s *scan) delegatedGrants() error {
	missing := missingResources{}
	err := list(s, "/v1.0/oauth2PermissionGrants", func(grant permissionGrant) error {
		res, found, err := s.resource(grant.ResourceID)
		if err != nil {
			return err
		}
		scopes := strings.Fields(grant.Scope)
		attrs := map[string]any{"grant_kind": "delegated_permission", "scopes": scopes}
		// Without the resource's app ID, the scopes cannot be judged.
		if res.AppID != "" {
			attrs["privileged"] = privileged(res.AppID, scopes...)
		}
		if grant.ConsentType == consentPrincipal && grant.PrincipalID != "" {
			attrs["on_behalf_of"] = record.Ref{
				Key: s.objectKey(grant.PrincipalID), RefKind: record.RefHuman,
			}
		}
		if !found {
			missing[grant.ResourceID]++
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
	if err != nil {
		return err
	}
	return s.warnMissingResources(instance(UnitDelegatedGrants), missing)
}
