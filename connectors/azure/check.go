package azure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Check implements sdk.Connector. It reads the first page of each list in every
// subscription, and asks every vault for one secret, key and certificate. No
// answer is taken from another vault, because each vault has its own roles,
// access policies and firewall.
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
		probes[i].err = s.probe(probes[i].vault, probes[i].collection.object)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	predictions := []sdk.Prediction{predict(discoveryUnit, listErr)}
	answers := map[record.Unit]error{}
	for _, p := range probes {
		answers[vaultUnit(p.collection.unitID, p.vault)] = p.err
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

// vaultProbe is one kind of object to ask one vault for, and its answer.
type vaultProbe struct {
	vault      vault
	collection collection
	err        error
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
	id string, list listAnswers, answers map[record.Unit]error,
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
				predictions = append(predictions, vaultPrediction(unit, v.Properties.RBAC,
					*step.contents, answers[unit]))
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

// The inner error codes of a refused Key Vault request that Microsoft
// documents. A vault with access policies answers AccessDenied, and an Azure
// RBAC vault ForbiddenByRbac.
// https://learn.microsoft.com/azure/key-vault/general/common-error-codes
const (
	codeFirewall     = "ForbiddenByFirewall"
	codeByRBAC       = "ForbiddenByRbac"
	codeAccessDenied = "AccessDenied"
)

// refusedError is a vault's 403 with its inner error code, which says why.
type refusedError struct {
	err  error
	code string
}

func (e *refusedError) Error() string { return e.err.Error() }
func (e *refusedError) Unwrap() error { return e.err }

// innerCode reads only the inner error code of a Key Vault error. The message
// beside it is never read, so that it cannot reach any output.
func innerCode(body []byte) string {
	var failure struct {
		Error struct {
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &failure) != nil {
		return ""
	}
	return failure.Error.Inner.Code
}

// vaultPrediction says whether one vault can be read, and if not, what to do.
// The two permission models need different fixes, because a vault with access
// policies ignores Azure roles and an Azure RBAC vault ignores access policies.
func vaultPrediction(unit record.Unit, rbac bool, c collection, err error) sdk.Prediction {
	prediction := predict(unit, err)
	if prediction.Access == sdk.AccessSufficient {
		return prediction
	}
	model := "access policies"
	fix := "add an access policy with " + c.policy + ", or switch them to Azure RBAC"
	if rbac {
		model = "Azure RBAC"
		fix = "assign Key Vault Reader on the vaults or their subscription"
	}
	reason := prediction.Detail
	if fetch.HasStatus(err, http.StatusForbidden) {
		reason = refusedFix(err, fix)
	}
	if prediction.Access == sdk.AccessInsufficient {
		reason += "; see docs/connect/azure.md"
	}
	prediction.Detail = string(prediction.Access) + " for vaults using " + model + ": " + reason
	return prediction
}

// refusedFix says what to do about a vault's 403. fix is the advice for a
// missing permission.
func refusedFix(err error, fix string) string {
	var refused *refusedError
	errors.As(err, &refused)
	switch {
	case refused == nil:
	case refused.code == codeFirewall:
		return "the vault's firewall refused the scanner: allow its address, or run it in a " +
			"network that the vault accepts. The permissions could not be tried"
	case refused.code == codeByRBAC, refused.code == codeAccessDenied:
		return fix
	}
	return fix + ", or allow the scanner in the vault's firewall. Azure did not say why it " +
		"refused"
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
