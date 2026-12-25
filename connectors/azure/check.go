package azure

import (
	"context"
	"fmt"
	"net/http"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Check implements sdk.Connector. It lists the subscriptions and tries the
// first maxProbed of them. For vault contents it asks one vault of each
// permission model for one item. Later subscriptions are reported as
// undetermined.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req, nil)
	if err != nil {
		return nil, err
	}
	subscriptions, listErr := s.subscriptions()
	predictions := []sdk.Prediction{predict(discoveryUnit, listErr)}
	for i, sub := range subscriptions {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i >= maxProbed {
			predictions = append(predictions, notProbed(sub.ID)...)
			continue
		}
		predictions = append(predictions, s.predictSubscription(sub.ID)...)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return append(predictions, inheritedPrediction(predictions, listErr)), nil
}

// inheritedPrediction takes the worst role_assignments prediction of all
// subscriptions. inherited_role_assignments reads all those lists, so a
// subscription that Ilune cannot read, or did not try, must show in its
// prediction.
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

// predictSubscription predicts the units of one subscription. If the vaults
// cannot be listed, there are no units for single vaults, and the prediction
// for the vaults unit says why.
func (s *scan) predictSubscription(id string) []sdk.Prediction {
	s.use(id)
	vaults, listErr := s.vaults()
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		unit := instanceOf(step.id, id)
		switch {
		case step.probe != nil:
			predictions = append(predictions, predict(unit, step.probe(s)))
		case step.contents == nil:
			predictions = append(predictions, predict(unit, listErr))
		case listErr == nil:
			predictions = append(predictions, s.predictContents(vaults, *step.contents)...)
		}
	}
	return predictions
}

// predictContents asks only one vault of each permission model for one item,
// and uses the answer for all vaults of that model. A vault may still differ.
// The two models need different fixes, because a vault with access policies
// ignores Azure roles and an Azure RBAC vault ignores access policies.
func (s *scan) predictContents(vaults []vault, c collection) []sdk.Prediction {
	answers := map[bool]error{}
	predictions := make([]sdk.Prediction, 0, len(vaults))
	for _, v := range vaults {
		rbac := v.Properties.RBAC
		err, asked := answers[rbac]
		if !asked {
			err = s.probe(v, c.object)
			answers[rbac] = err
		}
		prediction := modelPrediction(vaultUnit(c.unitID, v), rbac, c, err)
		switch prediction.Access {
		case sdk.AccessSufficient:
			prediction.Detail = ""
		case sdk.AccessInsufficient:
			prediction.Detail += "; see docs/connect/azure.md"
		case sdk.AccessUndetermined:
		}
		predictions = append(predictions, prediction)
	}
	return predictions
}

// modelPrediction applies the answer of one vault to a vault with the same
// permission model, and says what to do if it was refused.
func modelPrediction(unit record.Unit, rbac bool, c collection, err error) sdk.Prediction {
	model := "access policies"
	fix := "add an access policy with " + c.policy + ", or switch them to Azure RBAC"
	if rbac {
		model = "Azure RBAC"
		fix = "assign Key Vault Reader on the vaults or their subscription"
	}
	prediction := predict(unit, err)
	if fetch.HasStatus(err, http.StatusUnauthorized) {
		// A role or access policy does not help if the vault refused the token.
		fix = prediction.Detail
	}
	prefix := string(prediction.Access) + " for vaults using " + model
	switch prediction.Access {
	case sdk.AccessSufficient:
		prediction.Detail = prefix
	case sdk.AccessInsufficient:
		prediction.Detail = prefix + ": " + fix
	case sdk.AccessUndetermined:
		prediction.Detail = prefix + ": " + prediction.Detail
	}
	return prediction
}

// notProbed marks a subscription beyond maxProbed as undetermined. Its vaults
// are not listed, so there are no units for single vaults.
func notProbed(id string) []sdk.Prediction {
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		if step.contents != nil {
			continue
		}
		predictions = append(predictions, sdk.Prediction{
			Unit: instanceOf(step.id, id), Access: sdk.AccessUndetermined,
			Detail: fmt.Sprintf("not probed: check probes the first %d subscriptions", maxProbed),
		})
	}
	return predictions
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
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
