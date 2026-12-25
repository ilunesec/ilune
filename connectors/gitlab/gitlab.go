// Package gitlab is the Ilune connector for a GitLab instance. It needs an
// administrator's read-only token. It reads service accounts and bots, all
// access tokens and when each was last used, deploy keys, deploy tokens, and
// the names of CI/CD variables. It never decodes a token value or a variable's
// value.
package gitlab

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.1.0"

// Coverage unit kinds. Every unit has the single sub-scope "instance".
const (
	UnitMachineUsers = "machine_users"
	UnitAccessTokens = "access_tokens"
	UnitTokenUsage   = "token_usage"
	UnitDeployKeys   = "deploy_keys"
	UnitDeployTokens = "deploy_tokens"
	UnitCIVariables  = "ci_variables"
)

const (
	subScopeInstance = "instance"
	configURL        = "url"
	kindMachineUser  = "gitlab.machine_user"
	kindVariable     = "gitlab.ci_variable"
	pageSize         = "100"
	// adminPermission describes the token that every unit needs. It needs only
	// the read_api scope, plus admin_mode if Admin Mode is on.
	adminPermission = "administrator token with the read_api scope"
)

// Connector reads a GitLab instance.
type Connector struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New returns the GitLab connector.
func New() *Connector {
	return &Connector{now: time.Now}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "gitlab",
		DisplayName: "GitLab",
		Hosts:       fetch.SettingHosts(configURL, ""),
		Version:     Version,
		Namespaces: []string{
			"gitlab-user", "gitlab-token", "gitlab-deploy-key", "gitlab-deploy-token",
			"gitlab-variable",
		},
		IdentityKinds: []string{kindMachineUser},
		SignIn:        sdk.SignIn{AuthMethods: []string{"bearer"}},
		Units:         units(),
		Config: []sdk.ConfigField{{
			Name:     configURL,
			Help:     "the GitLab address, such as https://gitlab.example.com",
			Required: true,
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {"username": sdk.AttrString},
			record.TypeCredential: {
				"name":   sdk.AttrString,
				"scopes": sdk.AttrStrings,
				"access": sdk.AttrString,
			},
			record.TypeSecretEntry: {
				"variable_type":     sdk.AttrString,
				"environment_scope": sdk.AttrString,
				"protected":         sdk.AttrBool,
				"masked":            sdk.AttrBool,
				"hidden":            sdk.AttrBool,
			},
		},
	}
}

func units() []sdk.UnitKind {
	unit := func(id string, required bool, produces ...record.Type) sdk.UnitKind {
		return sdk.UnitKind{
			ID: id, SubScope: subScopeInstance, Required: required, Produces: produces,
			Permissions: []string{adminPermission},
		}
	}
	return []sdk.UnitKind{
		unit(UnitMachineUsers, true, record.TypeIdentity),
		unit(UnitAccessTokens, false, record.TypeCredential),
		unit(UnitTokenUsage, false, record.TypeUsage),
		unit(UnitDeployKeys, false, record.TypeCredential),
		unit(UnitDeployTokens, false, record.TypeCredential),
		unit(UnitCIVariables, false, record.TypeSecretEntry),
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeInstance)
}

// unitPlan sets the order of the units and the list that Check probes for each.
var unitPlan = []struct {
	id        string
	enumerate func(*scan) error
	probe     string
}{
	{UnitMachineUsers, (*scan).machineUsers, machineUsersPath},
	{UnitAccessTokens, (*scan).accessTokens, tokensPath},
	{UnitTokenUsage, (*scan).tokenUsage, tokensPath},
	{UnitDeployKeys, (*scan).deployKeys, "/api/v4/deploy_keys"},
	{UnitDeployTokens, (*scan).deployTokens, "/api/v4/deploy_tokens"},
	{UnitCIVariables, (*scan).variables, "/api/v4/admin/ci/variables"},
}

// baseURL checks the configured address. It keeps a path, because GitLab can
// run under one, such as https://example.com/gitlab.
func baseURL(address string) (*url.URL, error) {
	return fetch.BaseURL(configURL, address, "https://gitlab.example.com")
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	base, err := baseURL(req.Config[configURL])
	if err != nil {
		return nil, err
	}
	return &scan{
		Run:    fetch.Run{Ctx: ctx},
		base:   base.String(),
		host:   base.Hostname(),
		client: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep},
		now:    c.now,
	}, nil
}

// Discover implements sdk.Connector.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return err
	}
	s.Emit = emit
	requested := map[record.Unit]bool{}
	for _, unit := range req.Scope {
		requested[unit] = true
	}
	for _, step := range unitPlan {
		if !requested[instance(step.id)] {
			continue
		}
		if err := s.Unit(instance(step.id), func() error { return step.enumerate(s) }); err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It asks each unit's first list for one item.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	predictions := make([]sdk.Prediction, 0, len(unitPlan))
	for _, step := range unitPlan {
		var page []struct{}
		_, probeErr := s.client.Get(ctx, s.base+withPageSize(step.probe, "1"), &page)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, predict(instance(step.id), probeErr))
	}
	return predictions, nil
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "GitLab did not accept the token: check that it is valid and has not " +
				"expired or been revoked",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "use a token of an administrator with the read_api scope; see " +
				"connectors/gitlab/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
