package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// credential draws credential i of an application (p is partAppCredentials) or of a service
// principal. Most are client secrets. Some have expired, some expire soon and a few have no end
// date. A changed credential has expired since the first scan.
func (g *generator) credential(p part, i int, f fate) record.Credential {
	r := g.shape.rng(p, i)
	var key string
	holder := record.Ref{RefKind: record.RefIdentity}
	if p == partAppCredentials {
		app := r.IntN(g.counts.applications)
		holder.Key = "entra-app:" + g.appID(app)
		key = "entra-credential:" + g.appID(app) + "/" + g.shape.guid(p, i)
	} else {
		sp := r.IntN(max(1, g.firstManaged()))
		holder.Key = g.principalKey(sp)
		key = g.scoped("entra-credential", g.shape.guid(partPrincipals, sp)+"/"+g.shape.guid(p, i))
	}
	kind, identifiers := record.CredentialSecret, map[string]string{"key_id": g.shape.guid(p, i)}
	attrs := map[string]any{}
	switch roll := r.IntN(20); {
	case roll < 5:
		kind = record.CredentialCertificate
		identifiers["thumbprint"] = strings.ToUpper(strings.ReplaceAll(g.shape.guid(p, i), "-", ""))
		attrs["key_usage"] = "Verify"
	case roll == 5:
		kind = record.CredentialKey
		attrs["key_usage"] = "Sign"
	}
	start := g.daysAgo(r.IntN(730))
	attrs["valid_from"] = start.Format(time.RFC3339)
	end := start.AddDate(0, 0, 90+r.IntN(640))
	if f == changed {
		end = g.base.AddDate(0, 0, -1)
	}
	expiry, state := end.Format(time.RFC3339), record.CredentialActive
	switch {
	case r.IntN(25) == 0 && f != changed:
		expiry, state = record.ExpiryUnknown, record.CredentialStateUnknown
	case end.Before(g.base):
		state = record.CredentialInactive
	}
	return record.Credential{
		Type: record.TypeCredential, Key: key, Unit: unitOf(p), Kind: kind, Holder: holder,
		Expiry: expiry, State: state, Identifiers: identifiers, Attributes: attrs,
	}
}

// unitOfPart is the coverage unit each part's records belong to, from the units list.
var unitOfPart = func() map[part]record.Unit {
	parts := map[part]record.Unit{}
	for _, u := range units {
		for _, p := range u.parts {
			parts[p] = u.unit
		}
	}
	return parts
}()

func unitOf(p part) record.Unit { return unitOfPart[p] }

// owner draws owner relationship i of an application or of a service principal. About one
// object in seven has no owner, and one owner in ten is a group. Each object's owners are
// distinct, so every key is unique. An owner relationship changes only when its person does.
func (g *generator) owner(p part, i int, _ fate) record.Relationship {
	objects := ownedObjects(g.firstManaged())
	if p == partAppOwners {
		objects = ownedObjects(g.counts.applications)
	}
	object, nth := i%objects, i/objects
	first := g.shape.rng(p, object).IntN(g.counts.people)
	to := g.person((first + nth) % g.counts.people)
	if (object+nth)%10 == 0 {
		to = g.group((object*31 + nth) % g.counts.groups)
	}
	var from, objectID string
	if p == partAppOwners {
		from, objectID = "entra-app:"+g.appID(object), g.shape.guid(idApplicationObject, object)
	} else {
		from, objectID = g.principalKey(object), g.shape.guid(partPrincipals, object)
	}
	ownerID := to.Key[strings.LastIndex(to.Key, "/")+1:]
	return record.Relationship{
		Type: record.TypeRelationship, Key: g.scoped("entra-owned-by", objectID+"/"+ownerID),
		Unit: unitOf(p), Rel: record.RelOwnedBy, From: record.Ref{Key: from}, To: to,
		Attributes: map[string]any{"basis": "owner"},
	}
}

// trust draws federated credential i: a CI pipeline trusted to sign in as an application.
func (g *generator) trust(i int, f fate) record.Relationship {
	app := g.shape.rng(partTrusts, i).IntN(g.counts.applications)
	issuer := "https://token.actions.githubusercontent.com"
	subject := fmt.Sprintf("repo:example/service-%d:ref:refs/heads/main", i%500)
	if f == changed {
		subject = fmt.Sprintf("repo:example/service-%d:environment:production", i%500)
	}
	return record.Relationship{
		Type: record.TypeRelationship,
		Key:  "entra-fic:" + g.appID(app) + "/" + g.shape.guid(idTrust, i),
		Unit: unitOf(partTrusts), Rel: record.RelFederatedWith,
		From: record.Ref{Key: "entra-app:" + g.appID(app)},
		To: record.Ref{
			Key: "oidc-subject:" + issuer + "|" + subject, RefKind: record.RefExternalSubject,
		},
		Attributes: map[string]any{
			"issuer": issuer, "subject": subject, "audiences": []string{"api://AzureADTokenExchange"},
		},
	}
}

// instance links a service principal to this tenant's application it was created from.
func (g *generator) instance(i int, _ fate) record.Relationship {
	sp, app := g.resources()+i, i%g.counts.applications
	return record.Relationship{
		Type: record.TypeRelationship,
		Key:  g.scoped("entra-instance", g.shape.guid(partPrincipals, sp)),
		Unit: unitOf(partInstances), Rel: record.RelInstanceOf,
		From: record.Ref{Key: g.principalKey(sp)},
		To: record.Ref{
			Key: "entra-app:" + g.appID(app), RefKind: record.RefIdentity,
			DisplayName: g.appName(app),
		},
		Attributes: map[string]any{"app_defined_in": "this_tenant"},
	}
}

// appRole draws application permission grant i. Three roles in fifty are privileged, and a changed
// grant becomes one of them.
func (g *generator) appRole(i int, f fate) record.Relationship {
	r := g.shape.rng(partAppRoles, i)
	from, resource, role := r.IntN(g.counts.principals), r.IntN(g.resources()), r.IntN(appRoles)
	if f == changed {
		role = 0
	}
	_, _, resourceApp, _ := g.principalKind(resource)
	return record.Relationship{
		Type: record.TypeRelationship,
		Key:  g.scoped("entra-approle-assignment", g.shape.guid(partAppRoles, i)),
		Unit: unitOf(partAppRoles), Rel: record.RelHasPermission,
		From: record.Ref{Key: g.principalKey(from)},
		To: record.Ref{
			Key: g.principalKey(resource), RefKind: record.RefIdentity,
			DisplayName: g.principalName(resource),
		},
		Attributes: map[string]any{
			"grant": record.Ref{
				Key:     "entra-approle:" + resourceApp + "/" + g.shape.guid(idAppRole, role),
				RefKind: record.RefDefinition, DisplayName: fmt.Sprintf("Role%d.ReadWrite.All", role),
			},
			"grant_kind": "application_permission", "privileged": role < 3,
		},
	}
}

// directoryRole draws directory role assignment i, at the tenant's root scope.
func (g *generator) directoryRole(i int, f fate) record.Relationship {
	r := g.shape.rng(partDirectoryRoles, i)
	from, role := r.IntN(g.counts.principals), r.IntN(directoryRoleCount)
	if f == changed {
		role = 0
	}
	return record.Relationship{
		Type: record.TypeRelationship,
		Key:  g.scoped("entra-role-assignment", g.shape.guid(partDirectoryRoles, i)),
		Unit: unitOf(partDirectoryRoles), Rel: record.RelHasPermission,
		From: record.Ref{Key: g.principalKey(from)},
		To: record.Ref{
			Key: "entra-scope:" + g.shape.tenant(), RefKind: record.RefResource, DisplayName: "Directory",
		},
		Attributes: map[string]any{
			"grant": record.Ref{
				Key:     "entra-role:" + g.shape.guid(idDirectoryRole, role),
				RefKind: record.RefDefinition, DisplayName: fmt.Sprintf("Directory role %d", role),
			},
			"grant_kind": "role", "privileged": role < 5,
		},
	}
}

// delegated draws delegated permission grant i. Three grants in ten are on behalf of one person.
func (g *generator) delegated(i int, f fate) record.Relationship {
	r := g.shape.rng(partDelegated, i)
	from, resource := r.IntN(g.counts.principals), r.IntN(g.resources())
	scopes := []string{"openid", "profile", "User.Read"}
	if f == changed {
		scopes = append(scopes, "Directory.ReadWrite.All")
	}
	attrs := map[string]any{
		"grant_kind": "delegated_permission", "scopes": scopes, "privileged": f == changed,
	}
	if r.IntN(10) < 3 {
		person := g.person(r.IntN(g.counts.people))
		attrs["on_behalf_of"] = record.Ref{Key: person.Key, RefKind: record.RefHuman}
	}
	return record.Relationship{
		Type: record.TypeRelationship,
		Key:  g.scoped("entra-oauth2-grant", g.shape.guid(partDelegated, i)),
		Unit: unitOf(partDelegated), Rel: record.RelHasPermission,
		From: record.Ref{Key: g.principalKey(from)},
		To: record.Ref{
			Key: g.principalKey(resource), RefKind: record.RefIdentity,
			DisplayName: g.principalName(resource),
		},
		Attributes: attrs,
	}
}

// lastUse draws a usage record's last use: none in the window for about one in six, else up
// to 400 days back, so some identities are stale. A changed one was used on the base day.
func (g *generator) lastUse(p part, i int, f fate) *time.Time {
	r := g.shape.rng(p, i)
	switch {
	case f == changed:
		return g.daysAgo(0)
	case r.IntN(6) == 0:
		return nil
	default:
		return g.daysAgo(r.IntN(400))
	}
}

// signIn draws the sign-in activity of service principal i.
func (g *generator) signIn(i int, f fate) record.Usage {
	return record.Usage{
		Type: record.TypeUsage, Key: g.principalKey(i), Unit: unitOf(partSignIns),
		LastUsedAt: g.lastUse(partSignIns, i, f), Basis: "sign_in", Window: "unspecified",
	}
}

// credentialUse draws the activity of credential i, counting the applications' first.
func (g *generator) credentialUse(i int, f fate) record.Usage {
	key := ""
	if apps := g.counts.parts[partAppCredentials]; i < apps {
		key = g.credential(partAppCredentials, i, kept).Key
	} else {
		key = g.credential(partPrincipalCredentials, i-apps, kept).Key
	}
	return record.Usage{
		Type: record.TypeUsage, Key: key, Unit: unitOf(partCredentialUse),
		LastUsedAt: g.lastUse(partCredentialUse, i, f), Basis: "sign_in", Window: "unspecified",
	}
}
