package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// objectRead is something that a scan reads of each object in a list. The
// application permissions that allow it apply to the whole tenant, so trying it
// on one object shows what a scan will get for all of them.
type objectRead struct {
	what string
	// permission is the read-only permission that Microsoft's reference names,
	// or "" where it names only a write permission.
	permission string
	read       func(context.Context, *graph, guid) error
}

// pickedReads are the reads of the objects of one list.
type pickedReads struct {
	from          probe
	article, noun string
	pathOf        func(guid) string
	reads         []objectRead
}

func sponsorsRead(permission string, pathOf func(guid) string) objectRead {
	return objectRead{
		what: "sponsors", permission: permission,
		read: func(ctx context.Context, g *graph, id guid) error {
			_, err := g.sponsors(ctx, pathOf(id))
			return err
		},
	}
}

func blueprintObject(id guid) string { return blueprintPath(application{ID: id}) }

func blueprintPrincipalObject(id guid) string {
	return blueprintPrincipalPath(servicePrincipal{ID: id})
}

func agentIdentityObject(id guid) string { return agentIdentityPath(agentIdentity{ID: id}) }

// objectReads lists, for each unit, the reads of single objects that the list's
// permission does not cover, or may not. Check tries them.
//
// Every other read of one object is covered by its list's permission, by
// Microsoft's reference, so Check does not try it:
//   - owners and federated credentials of an application, owners and app role
//     assignments of a service principal, and the resource of a grant:
//     Application.Read.All
//   - owners of an agent identity blueprint, blueprint principal or agent
//     identity: the permission of that list
//   - sponsors of an agent user: User.Read.All
var objectReads = map[string][]pickedReads{
	UnitAgentBlueprints: {
		{
			from: probeBlueprints, article: "an", noun: "agent identity blueprint",
			pathOf: blueprintObject,
			reads: []objectRead{
				sponsorsRead(permissionApplications, blueprintObject),
				{
					what: "federated credentials", permission: permissionApplications,
					read: func(ctx context.Context, g *graph, id guid) error {
						_, err := g.federatedCredentials(ctx, applicationPath(application{ID: id}))
						return err
					},
				},
			},
		},
		{
			from: probeBlueprintPrincipals, article: "a", noun: "blueprint principal",
			pathOf: blueprintPrincipalObject,
			reads: []objectRead{
				sponsorsRead(permissionApplications, blueprintPrincipalObject),
			},
		},
	},
	UnitAgentIdentities: {{
		from: probeAgentIdentities, article: "an", noun: "agent identity",
		pathOf: agentIdentityObject,
		reads:  []objectRead{sponsorsRead("", agentIdentityObject)},
	}},
}

// readResults is what trying the reads of one unit showed.
type readResults struct {
	refused, failed, untried []string
	// permission is what allows the refused reads. A unit's reads all have the
	// same one.
	permission string
}

// tryReads tries the unit's reads of single objects and adds what they showed to
// what its lists showed.
func tryReads(
	ctx context.Context, g *graph, lists sdk.Prediction, picked []pickedReads,
	answers map[probe]answer,
) sdk.Prediction {
	var results readResults
	for _, reads := range picked {
		// A refused or failed list already says why nothing of it can be read.
		if answers[reads.from].err == nil {
			results.try(ctx, g, reads, answers[reads.from])
		}
	}
	var details []string
	if lists.Detail != "" {
		details = append(details, lists.Detail)
	}
	switch {
	case len(results.refused) > 0:
		lists.Access = sdk.AccessInsufficient
		details = append(details,
			refusedReads(results.refused, results.permission, answers[probeApplications]))
	case len(results.failed) > 0 && lists.Access == sdk.AccessSufficient:
		lists.Access = sdk.AccessUndetermined
	}
	details = append(append(details, results.failed...), results.untried...)
	lists.Detail = strings.Join(details, "; ")
	return lists
}

func (r *readResults) try(ctx context.Context, g *graph, reads pickedReads, list answer) {
	if list.picked == "" {
		missing := "there is no " + reads.noun
		if list.cutShort {
			missing = fmt.Sprintf("the first %d pages of the list held no %s",
				maxPickPages, reads.noun)
		}
		r.notTried(missing, reads.reads)
		return
	}
	// The ID comes from the source, so it must not change the request's address.
	id := guid(url.PathEscape(string(list.picked)))
	for i, read := range reads.reads {
		name := "the " + read.what + " of " + reads.article + " " + reads.noun
		err := read.read(ctx, g, id)
		gone, err := (&scan{graph: g}).deleted(ctx, reads.pathOf(id), err)
		switch {
		case gone:
			why := "the " + reads.noun + " that was picked was deleted during the check"
			r.notTried(why, reads.reads[i:])
			return
		case fetch.HasStatus(err, http.StatusForbidden):
			r.refused, r.permission = append(r.refused, name), read.permission
		case err != nil:
			r.failed = append(r.failed, failedRead(name, err))
		}
	}
}

func (r *readResults) notTried(why string, reads []objectRead) {
	what := make([]string, len(reads))
	for i, read := range reads {
		what[i] = read.what
	}
	r.untried = append(r.untried,
		why+", so reading its "+strings.Join(what, " and ")+" was not tried")
}

// refusedReads says why the reads cannot be done, and what would allow them.
func refusedReads(names []string, permission string, applications answer) string {
	what := names[len(names)-1]
	if len(names) > 1 {
		what = strings.Join(names[:len(names)-1], ", ") + " and " + what
	}
	what += " cannot be read: "
	const consequence = ", so a scan cannot complete this area; see docs/connect/entra.md"
	switch {
	case permission == "":
		return what + "Microsoft Graph refused them, and Microsoft names only a write " +
			"permission for this read. Ilune does not ask for write access" + consequence
	case applications.err == nil:
		// The list shows that the permission is granted, so granting it again
		// would not help.
		return what + "Microsoft Graph refused them, although Microsoft names " + permission +
			" for this read and the application list could be read" + consequence
	}
	return what + "grant the application permission " + permission
}

// failedRead leaves out the error's own text, which holds the request's address
// and so the object's ID.
func failedRead(name string, err error) string {
	var status *fetch.StatusError
	if errors.As(err, &status) {
		return fmt.Sprintf("reading %s failed: HTTP %d", name, status.Status)
	}
	return "reading " + name + " failed"
}
