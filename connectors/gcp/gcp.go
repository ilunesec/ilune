// Package gcp is the Ilune connector for Google Cloud. It reads one project's
// secrets in Secret Manager: name, creation, expiry and rotation. From each
// secret's IAM policy it reads which service accounts may use the secret. It
// never reads a secret value.
package gcp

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

// Coverage unit kinds. Every unit has the single sub-scope "project".
const (
	UnitSecrets              = "secrets"
	UnitSecretAccessPolicies = "secret_access_policies"
)

const (
	subScopeProject = "project"
	configProjectID = "project_id"
	kindSecret      = "gcp.secret_manager_secret" //nolint:gosec // G101: a kind name.
	defaultBase     = "https://secretmanager.googleapis.com/v1"
	listPermission  = "secretmanager.secrets.list"
	iamPermission   = "secretmanager.secrets.getIamPolicy"
)

var projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// Connector reads one Google Cloud project.
type Connector struct {
	// base is the API address. Tests point it at a fake.
	base  string
	sleep func(context.Context, time.Duration) error
}

// New returns the Google Cloud connector.
func New() *Connector {
	return &Connector{base: defaultBase}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "gcp",
		DisplayName: "Google Cloud",
		Hosts:       func(map[string]string) []string { return fetch.Hosts(defaultBase) },
		Version:     Version,
		Namespaces:  []string{"gcp-secret", "gcp-secret-grant"},
		SignIn:      sdk.SignIn{AuthMethods: []string{"google"}},
		Units: []sdk.UnitKind{
			{
				ID: UnitSecrets, SubScope: subScopeProject, Required: true,
				Produces:    []record.Type{record.TypeSecretEntry},
				Permissions: []string{listPermission},
			},
			{
				ID: UnitSecretAccessPolicies, SubScope: subScopeProject,
				Produces:      []record.Type{record.TypeRelationship},
				Relationships: []record.Rel{record.RelHasPermission},
				Permissions:   []string{listPermission, iamPermission},
			},
		},
		Config: []sdk.ConfigField{{
			Name: configProjectID, Help: "the Google Cloud project ID, such as acme-prod",
			Required: true,
		}},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeSecretEntry: {
				"project": sdk.AttrString, "next_rotation": sdk.AttrString,
				"replication": sdk.AttrString,
			},
			record.TypeRelationship: {
				"grant": sdk.AttrRef, "grant_kind": sdk.AttrString,
				"privileged": sdk.AttrBool, "conditional": sdk.AttrBool,
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeProject)
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	project := req.Config[configProjectID]
	if !projectPattern.MatchString(project) {
		return nil, fmt.Errorf("project_id %q is not a Google Cloud project ID", project)
	}
	return &scan{
		Run: fetch.Run{Ctx: ctx}, base: c.base, project: project,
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
	}{{UnitSecrets, (*scan).secrets}, {UnitSecretAccessPolicies, (*scan).accessPolicies}} {
		if !slices.Contains(req.Scope, instance(step.id)) {
			continue
		}
		if err := s.Unit(instance(step.id), func() error { return step.enumerate(s) }); err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It lists one secret, then reads that secret's
// IAM policy.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	var page secretPage
	_, listErr := s.client.Get(ctx, s.secretsURL()+"?pageSize=1", &page)
	policyErr := listErr
	if listErr == nil && len(page.Secrets) > 0 {
		var policy iamPolicy
		_, policyErr = s.client.Get(ctx, s.base+"/"+page.Secrets[0].Name+":getIamPolicy", &policy)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	policies := predict(instance(UnitSecretAccessPolicies), policyErr, iamPermission)
	if listErr == nil && len(page.Secrets) == 0 {
		policies = sdk.Prediction{
			Unit: policies.Unit, Access: sdk.AccessUndetermined,
			Detail: "the project has no secrets, so " + iamPermission + " could not be tried",
		}
	}
	return []sdk.Prediction{predict(instance(UnitSecrets), listErr, listPermission), policies}, nil
}

func predict(unit record.Unit, err error, permission string) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "Google Cloud did not accept the credential: check the credentials Ilune signs in with",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "grant " + permission + " on the project; see connectors/gcp/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
