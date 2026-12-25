package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// otherTenant owns the third-party applications.
const otherTenant = "0a1e7e57-0000-4000-8000-000000000002"

// These parts only number IDs. No records are drawn for them.
const (
	idApplicationObject part = iota + 64
	idPrincipalApp
	idPerson
	idGroup
	idAppRole
	idDirectoryRole
	idTrust
)

// Words that make up display names. A search for one team matches about one identity in
// twenty, as a search for a team or product name might in a real tenant.
var (
	teams = []string{
		"payments", "billing", "identity", "search", "catalog", "orders", "shipping",
		"analytics", "reporting", "marketing", "people", "finance", "security", "platform",
		"data", "learning", "mobile", "storefront", "support", "legal",
	}
	purposes = []string{
		"api", "worker", "sync", "etl", "bot", "deploy", "backup", "monitor", "gateway",
		"scheduler",
	}
	environments = []string{"prod", "staging", "dev", "test"}
	firstNames   = []string{
		"Ada", "Ben", "Cleo", "Dev", "Ema", "Finn", "Gia", "Hugo", "Iris", "Jon", "Kai", "Lena",
		"Milo", "Nia", "Omar", "Pia", "Quin", "Rosa", "Sam", "Tara", "Uma", "Vic", "Wen", "Xan",
		"Yara", "Zed", "Alba", "Bo", "Cyra", "Dan", "Eli", "Fay", "Gus", "Hana", "Ivo", "Jada",
		"Kit", "Lio", "Mae", "Ned",
	}
	lastNames = []string{
		"Abbott", "Baker", "Chen", "Diaz", "Evans", "Fischer", "Garcia", "Hughes", "Ito",
		"Jensen", "Khan", "Lopez", "Morris", "Novak", "Okafor", "Patel", "Quinn", "Reyes",
		"Smith", "Tanaka", "Ueda", "Varga", "Walsh", "Xu", "Young", "Zhang", "Ahmed", "Brown",
		"Costa", "Dubois", "Eriksen", "Fox", "Gray", "Hall", "Iqbal", "Jones", "Kim", "Lee",
		"Moreau", "Nash", "Olsen", "Price", "Rossi", "Silva", "Turner", "Usman", "Vos", "Wood",
		"Yilmaz", "Zimmer",
	}
)

// generator draws the records of one scan of a shape.
type generator struct {
	shape  shape
	counts counts
	scan   int
	// base is the time expiries and last uses are drawn around. Both scans share it, so a
	// record that is not changed is the same in both.
	base time.Time
}

func (g *generator) objectKey(id string) string {
	return "entra-object:" + g.shape.tenant() + "/" + id
}

func (g *generator) scoped(namespace, id string) string {
	return namespace + ":" + g.shape.tenant() + "/" + id
}

func (g *generator) appID(i int) string { return g.shape.guid(partApplications, i) }

func (g *generator) principalKey(i int) string {
	return g.objectKey(g.shape.guid(partPrincipals, i))
}

// instances is how many principals are instances of this tenant's applications. They come right
// after the resource APIs. The managed identities come last.
func (g *generator) instances() int { return g.counts.parts[partInstances] }

func (g *generator) resources() int { return min(resourceAPIs, g.counts.principals) }

func (g *generator) firstManaged() int { return g.counts.principals - g.counts.managed }

func (g *generator) daysAgo(days int) *time.Time {
	t := g.base.AddDate(0, 0, -days)
	return &t
}

// appName is application i's display name, which its service principal shares.
func (g *generator) appName(i int) string {
	return displayName(g.shape.rng(partApplications, i), i)
}

func displayName(r *draw, i int) string {
	return fmt.Sprintf("%s-%s-%s-%d", teams[r.IntN(len(teams))],
		purposes[r.IntN(len(purposes))], environments[r.IntN(len(environments))], i)
}

func (g *generator) application(i int, f fate) record.Line {
	r := g.shape.rng(partApplications, i)
	name := g.appName(i)
	audience := "AzureADMyOrg"
	if r.IntN(5) == 0 {
		audience = "AzureADMultipleOrgs"
	}
	state := record.SourceStateEnabled
	if r.IntN(20) == 0 {
		state = record.SourceStateDisabled
	}
	if f == changed {
		name += "-renamed"
	}
	return record.Identity{
		Type: record.TypeIdentity, Key: "entra-app:" + g.appID(i),
		Unit: "applications/tenant", Kind: "entra.application",
		Category: record.CategoryApplication, DisplayName: name, SourceState: state,
		Origin: record.OriginInternal, CreatedAt: g.daysAgo(r.IntN(2000)),
		Attributes: map[string]any{
			"object_id": g.shape.guid(idApplicationObject, i), "app_id": g.appID(i),
			"sign_in_audience": audience, "publisher_domain": "example.test",
			"has_service_principal": i < g.instances(),
		},
	}
}

// principalKind says what service principal i is: a resource API from another publisher,
// an instance of one of this tenant's applications, a third-party application or a managed
// identity.
func (g *generator) principalKind(i int) (kind, spType, appID, owner string) {
	switch {
	case i >= g.firstManaged():
		return "entra.managed_identity", "ManagedIdentity", g.shape.guid(idPrincipalApp, i),
			""
	case i < g.resources():
		return "entra.service_principal", "Application", g.shape.guid(idPrincipalApp, i),
			otherTenant
	case i < g.resources()+g.instances():
		app := (i - g.resources()) % g.counts.applications
		return "entra.service_principal", "Application", g.appID(app), g.shape.tenant()
	default:
		return "entra.service_principal", "Application", g.shape.guid(idPrincipalApp, i),
			otherTenant
	}
}

func (g *generator) origin(owner string, i int) record.Origin {
	switch {
	case owner == g.shape.tenant():
		return record.OriginInternal
	case owner == "" || i < g.resources():
		return record.OriginPlatform
	default:
		return record.OriginThirdParty
	}
}

func (g *generator) principalName(i int) string {
	if i >= g.resources() && i < g.resources()+g.instances() {
		return g.appName((i - g.resources()) % g.counts.applications)
	}
	return displayName(g.shape.rng(partPrincipals, i), i)
}

func (g *generator) principal(i int, f fate) record.Line {
	r := g.shape.rng(partPrincipals, i)
	kind, spType, appID, owner := g.principalKind(i)
	state := record.SourceStateEnabled
	if r.IntN(30) == 0 || f == changed {
		state = record.SourceStateDisabled
	}
	attrs := map[string]any{
		"object_id": g.shape.guid(partPrincipals, i), "app_id": appID,
		"service_principal_type": spType,
	}
	if owner != "" {
		attrs["owner_tenant_id"] = owner
	}
	return record.Identity{
		Type: record.TypeIdentity, Key: g.principalKey(i),
		Unit: "service_principals/tenant", Kind: kind, Category: record.CategoryWorkload,
		DisplayName: g.principalName(i), SourceState: state,
		Origin: g.origin(owner, i), Attributes: attrs,
	}
}

// person refers to person p as an owner. One account in 33 is disabled. In scan 2, the account of
// each person drawn as changed is disabled too, as when an owner leaves. The state depends only on
// the person, so all records that name them agree.
func (g *generator) person(p int) record.Ref {
	first, last := firstNames[p%len(firstNames)], lastNames[(p/len(firstNames))%len(lastNames)]
	state := record.AccountEnabled
	if p%33 == 0 || g.shape.fateOf(g.scan, idPerson, p) == changed {
		state = record.AccountDisabled
	}
	return record.Ref{
		Key: g.objectKey(g.shape.guid(idPerson, p)), RefKind: record.RefHuman,
		DisplayName: first + " " + last,
		Contact: fmt.Sprintf("%s.%s%d@example.test", strings.ToLower(first),
			strings.ToLower(last), p),
		AccountState: state,
	}
}

func (g *generator) group(n int) record.Ref {
	return record.Ref{
		Key: g.objectKey(g.shape.guid(idGroup, n)), RefKind: record.RefGroup,
		DisplayName: fmt.Sprintf("%s-owners-%d", teams[n%len(teams)], n),
	}
}
