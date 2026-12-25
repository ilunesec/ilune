// Package github is the Ilune connector for a GitHub organization. It reads the
// installed GitHub Apps, members' fine-grained personal access tokens and when
// each was last used, the names of Actions secrets, and repository deploy keys.
// GitHub never returns a secret value in these lists.
package github

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.1.0"

// Coverage unit kinds. Every unit has the single sub-scope "organization".
const (
	UnitAppInstallations  = "app_installations"
	UnitFineGrainedTokens = "fine_grained_tokens"
	UnitTokenUsage        = "token_usage"
	UnitActionsSecrets    = "actions_secrets"
	UnitDeployKeys        = "deploy_keys"
)

const (
	subScopeOrganization = "organization"
	configOrganization   = "organization"
	configAPIURL         = "api_url"
	defaultAPIURL        = "https://api.github.com"
	apiVersion           = "2026-03-10"
	kindInstallation     = "github.app_installation"
	kindSecret           = "github.actions_secret" //nolint:gosec // G101: a kind name.
	pageSize             = "100"
)

var organizationPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)

// Connector reads a GitHub organization.
type Connector struct {
	sleep func(context.Context, time.Duration) error
}

// New returns the GitHub connector.
func New() *Connector {
	return &Connector{}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "github",
		DisplayName: "GitHub",
		Hosts:       fetch.SettingHosts(configAPIURL, defaultAPIURL),
		Version:     Version,
		Namespaces: []string{
			"github-installation", "github-instance", "github-token", "github-secret",
			"github-deploy-key",
		},
		IdentityKinds: []string{kindInstallation},
		SignIn:        sdk.SignIn{AuthMethods: []string{"github", "bearer"}},
		Units:         units(),
		Config: []sdk.ConfigField{
			{Name: configOrganization, Help: "the organization's login, such as acme", Required: true},
			{
				Name: configAPIURL, Default: defaultAPIURL,
				Help: "the REST API address; for GitHub Enterprise Server, https://<host>/api/v3",
			},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeIdentity: {
				"app_slug": sdk.AttrString, "permissions": sdk.AttrStrings,
				"repository_selection": sdk.AttrString,
			},
			record.TypeCredential: {
				"name": sdk.AttrString, "permissions": sdk.AttrStrings,
				"repository_selection": sdk.AttrString, "read_only": sdk.AttrBool,
			},
			record.TypeSecretEntry: {"visibility": sdk.AttrString, "environment": sdk.AttrString},
		},
	}
}

func units() []sdk.UnitKind {
	return []sdk.UnitKind{
		{
			ID: UnitAppInstallations, SubScope: subScopeOrganization, Required: true,
			Produces:      []record.Type{record.TypeIdentity, record.TypeRelationship},
			Relationships: []record.Rel{record.RelInstanceOf},
			Permissions:   []string{"Administration (organization): read"},
		},
		{
			ID: UnitFineGrainedTokens, SubScope: subScopeOrganization,
			Produces:    []record.Type{record.TypeCredential},
			Permissions: []string{"Personal access tokens (organization): read, GitHub App only"},
		},
		{
			ID: UnitTokenUsage, SubScope: subScopeOrganization,
			Produces:    []record.Type{record.TypeUsage},
			Permissions: []string{"Personal access tokens (organization): read, GitHub App only"},
		},
		{
			ID: UnitActionsSecrets, SubScope: subScopeOrganization,
			Produces: []record.Type{record.TypeSecretEntry},
			Permissions: []string{
				"Secrets (organization): read", "Secrets (repository): read",
				"Environments (repository): read", "Metadata (repository): read",
			},
		},
		{
			ID: UnitDeployKeys, SubScope: subScopeOrganization,
			Produces: []record.Type{record.TypeCredential},
			Permissions: []string{
				"Administration (repository): read", "Metadata (repository): read",
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeOrganization)
}

// unitPlan sets the order of the units and the list that Check probes for each.
// Some units have one list for each repository. Check then also probes the
// first repository, because that needs another permission.
var unitPlan = []struct {
	id        string
	enumerate func(*scan) error
	probe     string
	repoProbe string
}{
	{UnitAppInstallations, (*scan).installations, "/installations", ""},
	{UnitFineGrainedTokens, (*scan).fineGrainedTokens, "/personal-access-tokens", ""},
	{UnitTokenUsage, (*scan).tokenUsage, "/personal-access-tokens", ""},
	{UnitActionsSecrets, (*scan).actionsSecrets, "/actions/secrets", ""},
	{UnitDeployKeys, (*scan).deployKeys, "/repos", "/keys"},
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	organization := req.Config[configOrganization]
	if !organizationPattern.MatchString(organization) {
		return nil, fmt.Errorf("organization %q is not a GitHub organization login", organization)
	}
	address := req.Config[configAPIURL]
	if address == "" {
		address = defaultAPIURL
	}
	api, err := fetch.BaseURL(configAPIURL, address, defaultAPIURL)
	if err != nil {
		return nil, err
	}
	base := api.String()
	return &scan{
		Run: fetch.Run{Ctx: ctx}, base: base, host: api.Hostname(), org: organization,
		client: &fetch.Client{
			HTTP: req.HTTP, Sleep: c.sleep, Header: http.Header{
				"Accept": {"application/vnd.github+json"}, "X-Github-Api-Version": {apiVersion},
			},
		},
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
		prediction := s.probe(ctx, instance(step.id), step.probe, step.repoProbe)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		predictions = append(predictions, prediction)
	}
	return predictions, nil
}

// probe asks for one item of a list. If repoPath is set, it also asks the first
// repository for one item.
func (s *scan) probe(ctx context.Context, unit record.Unit, path, repoPath string) sdk.Prediction {
	if repoPath == "" {
		_, err := s.client.Get(ctx, s.orgURL(path)+"?per_page=1", nil)
		return predict(unit, err)
	}
	var repos []repository
	if _, err := s.client.Get(ctx, s.orgURL(path)+"?per_page=1", &repos); err != nil {
		return predict(unit, err)
	}
	if len(repos) == 0 {
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessUndetermined,
			Detail: "the organization has no repositories to try " + repoPath + " on",
		}
	}
	_, err := s.client.Get(ctx, s.repoURL(repos[0], repoPath)+"?per_page=1", nil)
	return predict(unit, err)
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "GitHub did not accept the credential: check that the token or the GitHub " +
				"App key is valid and has not expired or been revoked",
		}
	case fetch.HasStatus(err, http.StatusForbidden, http.StatusNotFound):
		// GitHub answers 404, not 403, for some resources a token may not see.
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "give the GitHub App the read permissions in connectors/github/SETUP.md",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}
