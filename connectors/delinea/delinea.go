// Package delinea is the Ilune connector for Delinea Secret Server, in the cloud
// or on your own servers. It reads the metadata of the secrets that Ilune's
// account may list. It also reads the application accounts, which software uses
// to sign in, and when each last signed in. It never reads the value of a
// secret's field.
package delinea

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

// Coverage unit kinds. Every unit has the single sub-scope "instance".
const (
	UnitSecrets             = "secrets"
	UnitApplicationAccounts = "application_accounts"
	UnitAccountUsage        = "account_usage"
)

const (
	subScopeInstance    = "instance"
	configURL           = "url"
	kindSecret          = "delinea.secret"
	kindAccount         = "delinea.application_account"
	listPermission      = "List on the folders to scan"
	viewUsersPermission = "View Users role permission"
)

// Connector reads Delinea Secret Server.
type Connector struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New returns the Secret Server connector.
func New() *Connector {
	return &Connector{now: time.Now}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:            "delinea_secret_server",
		DisplayName:   "Delinea Secret Server",
		Hosts:         fetch.SettingHosts(configURL, ""),
		Version:       Version,
		Namespaces:    []string{"delinea-secret", "delinea-user"},
		IdentityKinds: []string{kindAccount},
		SignIn:        sdk.SignIn{AuthMethods: []string{"oauth2"}},
		Units: []sdk.UnitKind{
			{
				ID: UnitSecrets, SubScope: subScopeInstance, Required: true,
				Produces:    []record.Type{record.TypeSecretEntry},
				Permissions: []string{listPermission},
			},
			{
				ID: UnitApplicationAccounts, SubScope: subScopeInstance,
				Produces:    []record.Type{record.TypeIdentity},
				Permissions: []string{viewUsersPermission},
			},
			{
				ID: UnitAccountUsage, SubScope: subScopeInstance,
				Produces:    []record.Type{record.TypeUsage},
				Permissions: []string{viewUsersPermission},
			},
		},
		Config: []sdk.ConfigField{{
			Name: configURL, Required: true,
			Help: "Secret Server's address, such as https://example.secretservercloud.com or " +
				"https://ss.example.com/SecretServer",
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {"username": sdk.AttrString},
			record.TypeSecretEntry: {
				"template": sdk.AttrString, "auto_change": sdk.AttrBool, "out_of_sync": sdk.AttrBool,
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeInstance)
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	address, err := fetch.BaseURL(configURL, req.Config[configURL],
		"https://ss.example.com/SecretServer")
	if err != nil {
		return nil, err
	}
	return &scan{
		Run:    fetch.Run{Ctx: ctx},
		api:    address.String() + "/api/v1",
		host:   address.Hostname(),
		today:  c.now().UTC().Truncate(24 * time.Hour),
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
		{UnitSecrets, (*scan).secrets},
		{UnitApplicationAccounts, (*scan).applicationAccounts},
		{UnitAccountUsage, (*scan).accountUsage},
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

// Check implements sdk.Connector. It asks for one secret and one user.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	var page struct{}
	_, secretsErr := s.client.Get(ctx, s.api+"/secrets?paging.take=1", &page)
	_, usersErr := s.client.Get(ctx, s.api+"/users?paging.take=1&filter.includeInactive=true", &page)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return []sdk.Prediction{
		predict(instance(UnitSecrets), secretsErr, listPermission),
		predict(instance(UnitApplicationAccounts), usersErr, viewUsersPermission),
		predict(instance(UnitAccountUsage), usersErr, viewUsersPermission),
	}, nil
}

func predict(unit record.Unit, err error, permission string) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Secret Server did not accept the access token: check the application " +
				"account's credential",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "give Ilune's application account " + permission +
				"; see connectors/delinea/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
