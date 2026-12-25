// Package akeyless is the Ilune connector for Akeyless. It lists the account's
// auth methods, which are the machine identities that sign in. It also lists
// its secrets, keys and certificates, and the paths that each auth method's
// roles allow. It only reads lists, which never include a secret value.
package akeyless

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.1.0"

// Coverage unit kinds. Every unit has the single sub-scope "account".
const (
	UnitAuthMethods = "auth_methods"
	UnitItems       = "items"
	UnitRoleRules   = "role_rules"
)

const (
	subScopeAccount = "account"
	configAPIURL    = "api_url"
	defaultAPIURL   = "https://api.akeyless.io"
	kindAuthMethod  = "akeyless.auth_method"
	kindItem        = "akeyless.item"
	listItems       = "/list-items"
	listAuthMethods = "/auth-method-list"
	listRoles       = "/list-roles"
)

// Connector reads Akeyless.
type Connector struct {
	sleep func(context.Context, time.Duration) error
}

// New returns the Akeyless connector.
func New() *Connector {
	return &Connector{}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:            "akeyless",
		DisplayName:   "Akeyless",
		Hosts:         fetch.SettingHosts(configAPIURL, defaultAPIURL),
		Version:       Version,
		Namespaces:    []string{"akeyless-auth", "akeyless-item", "akeyless-grant"},
		IdentityKinds: []string{kindAuthMethod},
		SignIn:        sdk.SignIn{AuthMethods: []string{"akeyless"}},
		// Akeyless offers its list operations only as POSTs. They change
		// nothing.
		ReadOnlyPosts: []string{listItems, listAuthMethods, listRoles},
		Units: []sdk.UnitKind{
			{
				ID: UnitAuthMethods, SubScope: subScopeAccount, Required: true,
				Produces:    []record.Type{record.TypeIdentity},
				Permissions: []string{"list on auth methods (auth-method-rule /*)"},
			},
			{
				ID: UnitItems, SubScope: subScopeAccount,
				Produces:    []record.Type{record.TypeSecretEntry},
				Permissions: []string{"list on items (item-rule /*)"},
			},
			{
				ID: UnitRoleRules, SubScope: subScopeAccount,
				Produces:      []record.Type{record.TypeRelationship},
				Relationships: []record.Rel{record.RelHasPermission},
				Permissions:   []string{"list on roles (role-rule /*)"},
			},
		},
		Config: []sdk.ConfigField{{
			Name: configAPIURL, Default: defaultAPIURL,
			Help: "the Akeyless API address, or your gateway's, such as https://gw.example.com:8081",
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity:    {"auth_type": sdk.AttrString},
			record.TypeSecretEntry: {"item_type": sdk.AttrString, "auto_rotate": sdk.AttrBool},
			record.TypeRelationship: {
				"grant": sdk.AttrRef, "grant_kind": sdk.AttrString, "privileged": sdk.AttrBool,
				"capabilities": sdk.AttrStrings, "rule_type": sdk.AttrString,
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeAccount)
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	address := req.Config[configAPIURL]
	if address == "" {
		address = defaultAPIURL
	}
	api, err := fetch.BaseURL(configAPIURL, address, defaultAPIURL)
	if err != nil {
		return nil, err
	}
	return &scan{
		Run:    fetch.Run{Ctx: ctx},
		base:   api.String(),
		host:   api.Hostname(),
		client: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep},
	}, nil
}

// Discover implements sdk.Connector.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return err
	}
	s.Emit = emit
	for _, step := range []struct {
		id        string
		enumerate func(*scan) error
	}{
		{UnitAuthMethods, (*scan).authMethods},
		{UnitItems, (*scan).items},
		{UnitRoleRules, (*scan).roleRules},
	} {
		if !slices.Contains(req.Scope, instance(step.id)) {
			continue
		}
		if err := s.Unit(instance(step.id), func() error { return step.enumerate(s) }); err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It asks each list for its first page.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	predictions := make([]sdk.Prediction, 0, 3)
	for _, probe := range []struct{ unit, path string }{
		{UnitAuthMethods, listAuthMethods}, {UnitItems, listItems}, {UnitRoleRules, listRoles},
	} {
		body, err := pageRequest(probe.path, "")
		if err != nil {
			return nil, err
		}
		_, probeErr := s.client.Post(ctx, s.base+probe.path, nil, body, nil)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, predict(instance(probe.unit), probeErr))
	}
	return predictions, nil
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized, http.StatusForbidden):
		// Akeyless answers 401 when no role grants the permission, so here,
		// unlike with other sources, a 401 means a permission is missing. A
		// wrong access key already fails at sign-in.
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "give Ilune's auth method a role with the list rules in connectors/akeyless/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
