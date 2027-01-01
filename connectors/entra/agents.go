package entra

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ilunesec/ilune/record"
)

// These lists return only agents. The general application and service principal
// lists return agents too, so the applications and service_principals units
// skip them. Each agent then belongs to one unit.
const (
	agentBlueprintsPath     = "/v1.0/applications/microsoft.graph.agentIdentityBlueprint"
	agentIdentitiesPath     = "/v1.0/servicePrincipals/microsoft.graph.agentIdentity"
	blueprintPrincipalsPath = "/v1.0/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal"
	agentUsersPath          = "/v1.0/users/microsoft.graph.agentUser"
)

func (g *graph) sponsors(ctx context.Context, objectPath string) ([]owner, error) {
	return collect[owner](ctx, g, relatedPath(objectPath, "sponsors"))
}

type accountable struct {
	owners   []owner
	sponsors []owner
}

// readAccountable reads the owners and sponsors of an agent. objectPath must
// include the object's derived type.
func (s *scan) readAccountable(ctx context.Context, objectPath string) (accountable, error) {
	owners, err := collect[owner](ctx, s.graph, relatedPath(objectPath, "owners"))
	if err != nil {
		return accountable{}, err
	}
	sponsors, err := s.graph.sponsors(ctx, objectPath)
	return accountable{owners: owners, sponsors: sponsors}, err
}

func (s *scan) emitAccountable(
	unit record.Unit, key string, objectID guid, people accountable,
) error {
	if err := s.ownedBy(unit, key, objectID, people.owners, asOwner); err != nil {
		return err
	}
	return s.ownedBy(unit, key, objectID, people.sponsors, asSponsor)
}

// ---------------------------------------------------------------------------
// agent_blueprints
// ---------------------------------------------------------------------------

func (s *scan) agentBlueprints() error {
	const path = agentBlueprintsPath + "?$select=id,appId,displayName,createdDateTime," +
		"signInAudience,publisherDomain,passwordCredentials,keyCredentials"
	err := s.graph.pages(s.Ctx, path, func(page []json.RawMessage) error {
		blueprints, err := decodeAll[application](page)
		if err != nil {
			return err
		}
		return inListed(s, listing[application]{UnitAgentBlueprints, blueprints, blueprintPath},
			s.blueprintDetails, s.blueprint)
	})
	if err != nil {
		return err
	}
	const principalsPath = blueprintPrincipalsPath +
		"?$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId"
	return s.graph.pages(s.Ctx, principalsPath, func(page []json.RawMessage) error {
		principals, err := decodeAll[servicePrincipal](page)
		if err != nil {
			return err
		}
		people := func(ctx context.Context, sp servicePrincipal) (accountable, error) {
			return s.readAccountable(ctx, blueprintPrincipalPath(sp))
		}
		objects := listing[servicePrincipal]{UnitAgentBlueprints, principals, blueprintPrincipalPath}
		return inListed(s, objects, people, s.blueprintPrincipal)
	})
}

func blueprintPath(blueprint application) string {
	return "applications/" + string(blueprint.ID) + "/microsoft.graph.agentIdentityBlueprint"
}

func blueprintPrincipalPath(sp servicePrincipal) string {
	return "servicePrincipals/" + string(sp.ID) + "/microsoft.graph.agentIdentityBlueprintPrincipal"
}

type blueprintDetails struct {
	people accountable
	trusts []federatedCredential
}

func (s *scan) blueprintDetails(
	ctx context.Context, blueprint application,
) (blueprintDetails, error) {
	people, err := s.readAccountable(ctx, blueprintPath(blueprint))
	if err != nil {
		return blueprintDetails{}, err
	}
	trusts, err := s.graph.federatedCredentials(ctx, applicationPath(blueprint))
	return blueprintDetails{people: people, trusts: trusts}, err
}

// blueprint records an agent identity blueprint. The blueprint holds the
// credentials that its agent identities sign in with.
func (s *scan) blueprint(blueprint application, details blueprintDetails) error {
	unit := instance(UnitAgentBlueprints)
	key := appKey(blueprint.AppID)
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kindAgentBlueprint,
		Category:    record.CategoryApplication,
		Agent:       true,
		DisplayName: blueprint.DisplayName,
		SourceState: record.SourceStateUnknown,
		Origin:      record.OriginInternal,
		CreatedAt:   blueprint.CreatedDateTime,
		Attributes: attributes("object_id", string(blueprint.ID), "app_id", string(blueprint.AppID),
			"sign_in_audience", blueprint.SignInAudience,
			"publisher_domain", blueprint.PublisherDomain),
	})
	if err != nil {
		return err
	}
	holder := record.Ref{Key: key, RefKind: record.RefIdentity}
	err = s.credentials(unit, holder, appCredentialPrefix(blueprint.AppID),
		blueprint.PasswordCredentials, blueprint.KeyCredentials)
	if err != nil {
		return err
	}
	if err := s.emitAccountable(unit, key, blueprint.ID, details.people); err != nil {
		return err
	}
	return s.trusts(unit, blueprint, details.trusts)
}

func (s *scan) blueprintPrincipal(sp servicePrincipal, people accountable) error {
	unit := instance(UnitAgentBlueprints)
	key := s.objectKey(sp.ID)
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kindAgentBlueprintPrincipal,
		Category:    record.CategoryWorkload,
		Agent:       true,
		DisplayName: sp.DisplayName,
		SourceState: enabledState(sp.AccountEnabled),
		Origin:      s.origin(sp.AppOwnerOrganizationID),
		Attributes: attributes("object_id", string(sp.ID), "app_id", string(sp.AppID),
			"owner_tenant_id", string(sp.AppOwnerOrganizationID)),
	})
	if err != nil {
		return err
	}
	if sp.AppID != "" {
		err := s.instanceOf(unit, sp.ID, sp.AppID, sp.DisplayName,
			s.definedIn(sp.AppOwnerOrganizationID))
		if err != nil {
			return err
		}
	}
	return s.emitAccountable(unit, key, sp.ID, people)
}

// ---------------------------------------------------------------------------
// agent_identities
// ---------------------------------------------------------------------------

func (s *scan) agentIdentities() error {
	const path = agentIdentitiesPath +
		"?$select=id,displayName,accountEnabled,createdDateTime,agentIdentityBlueprintId"
	return s.graph.pages(s.Ctx, path, func(page []json.RawMessage) error {
		agents, err := decodeAll[agentIdentity](page)
		if err != nil {
			return err
		}
		people := func(ctx context.Context, agent agentIdentity) (accountable, error) {
			return s.readAccountable(ctx, agentIdentityPath(agent))
		}
		return inListed(s, listing[agentIdentity]{UnitAgentIdentities, agents, agentIdentityPath},
			people, s.agentIdentity)
	})
}

func agentIdentityPath(agent agentIdentity) string {
	return "servicePrincipals/" + string(agent.ID) + "/microsoft.graph.agentIdentity"
}

// agentIdentity records an agent identity. It has no credentials of its own and
// signs in with its blueprint's.
func (s *scan) agentIdentity(agent agentIdentity, people accountable) error {
	unit := instance(UnitAgentIdentities)
	key := s.objectKey(agent.ID)
	// The blueprint principal shows who defined the blueprint. It is only known
	// if the service principal list can be read.
	origin, definedIn, blueprintName := record.OriginUnknown, "unknown", ""
	principal, found, known := s.principalOf(agent.AgentIdentityBlueprintID)
	if err := s.warnUnknownPrincipals(known); err != nil {
		return err
	}
	if found {
		origin = s.origin(principal.AppOwnerOrganizationID)
		definedIn = s.definedIn(principal.AppOwnerOrganizationID)
		blueprintName = principal.DisplayName
	}
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kindAgentIdentity,
		Category:    record.CategoryWorkload,
		Agent:       true,
		DisplayName: agent.DisplayName,
		SourceState: enabledState(agent.AccountEnabled),
		Origin:      origin,
		CreatedAt:   agent.CreatedDateTime,
		Attributes:  attributes("object_id", string(agent.ID)),
	})
	if err != nil {
		return err
	}
	if agent.AgentIdentityBlueprintID != "" {
		err := s.instanceOf(unit, agent.ID, agent.AgentIdentityBlueprintID, blueprintName,
			definedIn)
		if err != nil {
			return err
		}
	}
	return s.emitAccountable(unit, key, agent.ID, people)
}

// ---------------------------------------------------------------------------
// agent_users
// ---------------------------------------------------------------------------

func (s *scan) agentUsers() error {
	const path = agentUsersPath +
		"?$select=id,displayName,accountEnabled,createdDateTime,identityParentId"
	return s.graph.pages(s.Ctx, path, func(page []json.RawMessage) error {
		users, err := decodeAll[agentUser](page)
		if err != nil {
			return err
		}
		sponsors := func(ctx context.Context, user agentUser) ([]owner, error) {
			return s.graph.sponsors(ctx, agentUserPath(user))
		}
		return inListed(s, listing[agentUser]{UnitAgentUsers, users, agentUserPath},
			sponsors, s.agentUser)
	})
}

func agentUserPath(user agentUser) string {
	return "users/" + string(user.ID)
}

// agentUser records an agent user. It has no credentials and signs in through
// its parent agent identity. Graph does not say which tenant defined it, so the
// parent's record carries the origin.
func (s *scan) agentUser(user agentUser, sponsors []owner) error {
	if user.IdentityParentID == "" {
		// Every agent user has a parent, so Graph withheld it. Without
		// User.Read.All, Graph returns only basic profile properties.
		return fmt.Errorf("graph returned agent user %s without its parent agent identity; "+
			"grant the application permission User.Read.All", user.ID)
	}
	unit := instance(UnitAgentUsers)
	key := s.objectKey(user.ID)
	err := s.identity(record.Identity{
		Key:         key,
		Unit:        unit,
		Kind:        kindAgentUser,
		Category:    record.CategoryWorkload,
		Agent:       true,
		DisplayName: user.DisplayName,
		SourceState: enabledState(user.AccountEnabled),
		Origin:      record.OriginUnknown,
		CreatedAt:   user.CreatedDateTime,
		Attributes:  attributes("object_id", string(user.ID)),
	})
	if err != nil {
		return err
	}
	err = s.relationship(record.Relationship{
		Key:  s.scoped("entra-agent-parent", string(user.ID)),
		Unit: unit,
		Rel:  record.RelAuthenticatesVia,
		From: record.Ref{Key: key},
		To:   record.Ref{Key: s.objectKey(user.IdentityParentID), RefKind: record.RefIdentity},
	})
	if err != nil {
		return err
	}
	return s.ownedBy(unit, key, user.ID, sponsors, asSponsor)
}
