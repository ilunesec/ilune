package azure

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Check implements sdk.Connector. It reads the first page of each list in every
// subscription. It asks every vault for its secrets, keys and certificates, and
// for the details of one key and one certificate. No answer is taken from
// another vault, because each vault has its own roles, access policies and
// firewall.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req, nil)
	if err != nil {
		return nil, err
	}
	subscriptions, listErr := s.subscriptions()
	lists := make([]listAnswers, len(subscriptions))
	inParallel(ctx, len(subscriptions), func(i int) {
		lists[i] = s.askLists(subscriptions[i].ID)
	})
	probes := vaultProbes(lists)
	inParallel(ctx, len(probes), func(i int) {
		probes[i].details, probes[i].err = s.probe(probes[i].vault, probes[i].collection)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	predictions := []sdk.Prediction{predict(discoveryUnit, listErr)}
	answers := map[record.Unit]vaultProbe{}
	for _, p := range probes {
		answers[vaultUnit(p.collection.unitID, p.vault)] = p
	}
	for i, sub := range subscriptions {
		predictions = append(predictions, predictSubscription(sub.ID, lists[i], answers)...)
	}
	return append(predictions, inheritedPrediction(predictions, listErr)), nil
}

// CheckSignIn lists the subscriptions and nothing else. That shows whether the
// sign-in works, and takes no longer in a tenant with many vaults.
func (c *Connector) CheckSignIn(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req, nil)
	if err != nil {
		return nil, err
	}
	_, listErr := s.subscriptions()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return []sdk.Prediction{predict(discoveryUnit, listErr)}, nil
}

// inParallel calls do for 0 to n-1, at most maxParallelChecks at a time. One
// failure does not stop the others. Once ctx ends it starts no more.
func inParallel(ctx context.Context, n int, do func(i int)) {
	slots := make(chan struct{}, maxParallelChecks)
	var group sync.WaitGroup
	defer group.Wait()
	for i := range n {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		// select picks at random if a slot is free and ctx has ended.
		if ctx.Err() != nil {
			return
		}
		group.Go(func() {
			defer func() { <-slots }()
			do(i)
		})
	}
}

// listAnswers is what one subscription answered. byUnit holds the answers for
// the units that do not use the vault list.
type listAnswers struct {
	vaults   []vault
	vaultErr error
	byUnit   map[string]error
}

// askLists asks one subscription for its lists. It works on a copy of the scan,
// because the lists of several subscriptions are asked at the same time.
func (s *scan) askLists(id string) listAnswers {
	own := *s
	own.use(id)
	answers := listAnswers{byUnit: map[string]error{}}
	answers.vaults, answers.vaultErr = own.readVaults(own.subscription)
	for _, step := range unitPlan {
		if step.probe != nil {
			answers.byUnit[step.id] = step.probe(&own)
		}
	}
	return answers
}

func vaultProbes(lists []listAnswers) []vaultProbe {
	var probes []vaultProbe
	for _, list := range lists {
		for _, v := range list.vaults {
			for _, step := range unitPlan {
				if step.contents != nil {
					probes = append(probes, vaultProbe{vault: v, collection: *step.contents})
				}
			}
		}
	}
	return probes
}

// predictSubscription predicts the units of one subscription. If the vaults
// cannot be listed, there are no units for single vaults, and the prediction
// for the vaults unit says why.
func predictSubscription(
	id string, list listAnswers, answers map[record.Unit]vaultProbe,
) []sdk.Prediction {
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		unit := instanceOf(step.id, id)
		switch {
		case step.probe != nil:
			predictions = append(predictions, predict(unit, list.byUnit[step.id]))
		case step.contents == nil:
			predictions = append(predictions, predict(unit, list.vaultErr))
		default:
			for _, v := range list.vaults {
				unit := vaultUnit(step.contents.unitID, v)
				predictions = append(predictions, vaultPrediction(unit, answers[unit]))
			}
		}
	}
	return predictions
}

// inheritedPrediction takes the worst role_assignments prediction of all
// subscriptions. inherited_role_assignments reads all those lists, so a
// subscription that Ilune cannot read must show in its prediction.
func inheritedPrediction(predictions []sdk.Prediction, listErr error) sdk.Prediction {
	worst := predict(inheritedUnit, listErr)
	for _, prediction := range predictions {
		if prediction.Unit.Kind() == UnitRoleAssignments && worse(prediction, worst) {
			worst = prediction
			worst.Unit = inheritedUnit
		}
	}
	return worst
}

// worse reports whether a is worse than b: insufficient, then undetermined,
// then sufficient.
func worse(a, b sdk.Prediction) bool {
	rank := map[sdk.Access]int{
		sdk.AccessSufficient: 0, sdk.AccessUndetermined: 1, sdk.AccessInsufficient: 2,
	}
	return rank[a.Access] > rank[b.Access]
}

// vaultPrediction says whether one vault can be read, and if not, what to do.
func vaultPrediction(unit record.Unit, p vaultProbe) sdk.Prediction {
	prediction := predict(unit, p.err)
	rbac, c := p.vault.Properties.RBAC, p.collection
	switch {
	case prediction.Access == sdk.AccessSufficient:
		prediction.Detail = detailsNote(p.details, rbac, c)
		return prediction
	case fetch.HasStatus(p.err, http.StatusForbidden):
		prediction.Detail = refusedAdvice(p.err, rbac, c)
	}
	if prediction.Access == sdk.AccessInsufficient {
		prediction.Detail += "; see docs/connect/azure.md"
	}
	return prediction
}

// detailsNote says what a readable area still lacks. A scan marks the area
// complete and warns if it cannot read the details, so the access stays
// sufficient.
func detailsNote(details detailsRead, rbac bool, c collection) string {
	switch details {
	case detailsRefused:
		fix := roleAdvice
		if !rbac {
			fix = "this vault uses access policies. Add " + c.object + "/get to the scanner's policy"
		}
		return "the names can be read, but not the details: " + fix + "; see docs/connect/azure.md"
	case detailsUntried:
		return "there is no " + strings.TrimSuffix(c.object, "s") +
			" to read the details of, so reading the details was not tried"
	case detailsNotLacking:
	}
	return ""
}

// roleAdvice and policyAdvice say how to give the missing permission. The two
// permission models need different fixes, because a vault with access policies
// ignores Azure roles and an Azure RBAC vault ignores access policies.
const roleAdvice = "this vault uses Azure RBAC. Assign Key Vault Reader on it or on its " +
	"subscription"

func policyAdvice(c collection) string {
	return "this vault uses access policies. Add one with " + c.policy +
		", or switch the vault to Azure RBAC"
}

// refusedAdvice says what to do about a vault's 403.
func refusedAdvice(err error, rbac bool, c collection) string {
	fix := policyAdvice(c)
	if rbac {
		fix = roleAdvice
	}
	var refused *refusedError
	errors.As(err, &refused)
	switch {
	case refused == nil:
	case refused.code == codeFirewall:
		return "the vault's firewall refused the scanner. Allow its address, or run it in a " +
			"network that the vault accepts. The permissions could not be tried"
	case refused.code == codeByRBAC, refused.code == codeAccessDenied:
		return fix
	}
	return "Ilune could not tell whether it is the permission or the firewall: " + fix +
		". Also check that the vault's firewall allows the scanner"
}

// noAnswer says what to do about each cause of a request that got no answer.
// The empty cause is one that Ilune cannot tell.
var noAnswer = map[record.Cause]string{
	record.CauseDNS: "the host name was not found: check DNS. A vault with a private " +
		"endpoint needs its private DNS zone",
	record.CauseConnectionRefused: "the connection was refused: check the firewalls and " +
		"proxy between the scanner and Azure",
	record.CauseTLSUntrusted: "the certificate was not trusted: if a proxy inspects TLS, " +
		"add its CA to the source's ca_file",
	record.CauseTimeout: "there was no answer in time: check the route, firewalls and proxy " +
		"between the scanner and Azure",
	"": "the host could not be reached: check the network and proxy",
}

// unanswered returns the advice for a request that got no answer, or "" if err
// is something else. It reads the cause as a scan reports it.
func unanswered(unit record.Unit, err error) string {
	switch reading := fetch.Assertion(unit, err, 0); {
	case reading.Reason == fetch.ReasonSignInFailed:
		return ""
	case reading.Reason == fetch.ReasonUnreachable:
		return noAnswer[reading.Cause]
	case errors.Is(err, context.DeadlineExceeded):
		return noAnswer[record.CauseTimeout]
	}
	return ""
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Azure did not accept the access token: check the credential and the tenant ID",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "assign the Reader role on each subscription, and for vault contents " +
				"Key Vault Reader (or a list access policy) on each vault; see docs/connect/azure.md",
		}
	}
	undetermined := sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined}
	switch advice := unanswered(unit, err); {
	case fetch.HasStatus(err, http.StatusTooManyRequests):
		undetermined.Detail = "Azure throttled the request: run ilune check again later"
	case advice != "":
		undetermined.Detail = advice
	default:
		undetermined.Detail = err.Error()
	}
	return undetermined
}
