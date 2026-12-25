// Package conjur is the Ilune connector for CyberArk Conjur (open source,
// Enterprise and Cloud). It reads hosts, the metadata of variables, and which
// hosts may read or fetch each variable. It only lists resources, which never
// returns a secret value. Conjur shows Ilune only the resources that Ilune's host
// may read, so the scan covers only those.
package conjur

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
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
	UnitHosts               = "hosts"
	UnitVariables           = "variables"
	UnitVariablePermissions = "variable_permissions"
)

const (
	subScopeAccount = "account"
	configURL       = "url"
	configAccount   = "account"
	kindHost        = "conjur.host"
	kindVariable    = "conjur.variable"
	maxPageSize     = 1000
	readPermission  = "read on the hosts and variables to list"
)

var accountPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Connector reads CyberArk Conjur.
type Connector struct {
	pageSize int
	sleep    func(context.Context, time.Duration) error
}

// New returns the Conjur connector.
func New() *Connector {
	return &Connector{pageSize: maxPageSize}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:            "conjur",
		DisplayName:   "CyberArk Conjur",
		Hosts:         fetch.SettingHosts(configURL, ""),
		Version:       Version,
		Namespaces:    []string{"conjur-host", "conjur-variable", "conjur-grant"},
		IdentityKinds: []string{kindHost},
		SignIn:        sdk.SignIn{AuthMethods: []string{"conjur"}},
		Units: []sdk.UnitKind{
			{
				ID: UnitHosts, SubScope: subScopeAccount, Required: true,
				Produces:    []record.Type{record.TypeIdentity},
				Permissions: []string{readPermission},
			},
			{
				ID: UnitVariables, SubScope: subScopeAccount,
				Produces:    []record.Type{record.TypeSecretEntry},
				Permissions: []string{readPermission},
			},
			{
				ID: UnitVariablePermissions, SubScope: subScopeAccount,
				Produces:      []record.Type{record.TypeRelationship},
				Relationships: []record.Rel{record.RelHasPermission},
				Permissions:   []string{readPermission},
			},
		},
		Config: []sdk.ConfigField{
			{
				Name: configURL, Required: true,
				Help: "Conjur's address, such as https://conjur.example.com or, for Conjur Cloud, " +
					"https://<subdomain>.secretsmgr.cyberark.cloud/api",
			},
			{Name: configAccount, Required: true, Help: "the Conjur account, such as myorg"},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity:    {"policy": sdk.AttrString},
			record.TypeSecretEntry: {"policy": sdk.AttrString, "version_count": sdk.AttrNumber},
			record.TypeRelationship: {
				"grant": sdk.AttrRef, "grant_kind": sdk.AttrString, "privileged": sdk.AttrBool,
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeAccount)
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	address, err := fetch.BaseURL(configURL, req.Config[configURL], "https://conjur.example.com")
	if err != nil {
		return nil, err
	}
	account := req.Config[configAccount]
	if !accountPattern.MatchString(account) {
		return nil, fmt.Errorf("account %q is not a Conjur account name", account)
	}
	return &scan{
		Run:      fetch.Run{Ctx: ctx},
		base:     address.String(),
		host:     address.Hostname(),
		account:  account,
		client:   &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep},
		pageSize: c.pageSize,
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
		{UnitHosts, (*scan).hosts},
		{UnitVariables, (*scan).variables},
		{UnitVariablePermissions, (*scan).permissions},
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

// Check implements sdk.Connector. It asks for one host and one variable,
// because listing needs no permission other than read.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	var hosts, variables []resource
	_, hostErr := s.client.Get(ctx, s.listURL("host", 0, 1), &hosts)
	_, variableErr := s.client.Get(ctx, s.listURL("variable", 0, 1), &variables)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return []sdk.Prediction{
		predict(instance(UnitHosts), hostErr), predict(instance(UnitVariables), variableErr),
		predict(instance(UnitVariablePermissions), variableErr),
	}, nil
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Conjur did not accept the access token: check the host's credential and the account",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "permit Ilune's host read on each host and variable; see connectors/conjur/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
