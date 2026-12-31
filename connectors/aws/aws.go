// Package aws is the Ilune connector for AWS. It lists the secrets in Secrets
// Manager for one AWS account, in the regions you configure. It records names,
// dates, rotation and the last day each secret was read. It only calls
// ListSecrets, which never returns a secret value.
package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.1.0"

// Coverage unit kinds. Every unit has the single sub-scope "account".
const (
	UnitSecrets      = "secrets"
	UnitSecretAccess = "secret_access"
)

const (
	subScopeAccount = "account"
	configAccountID = "account_id"
	configRegions   = "regions"
	kindSecret      = "aws.secrets_manager_secret"
	listSecrets     = "secretsmanager.ListSecrets"
	listPermission  = "secretsmanager:ListSecrets"
)

var (
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
)

// Connector reads one AWS account.
type Connector struct {
	// endpoint returns a region's Secrets Manager address. Tests point it at a
	// fake.
	endpoint func(region string) string
	sleep    func(context.Context, time.Duration) error
}

// New returns the AWS connector.
func New() *Connector {
	return &Connector{endpoint: func(region string) string {
		return "https://secretsmanager." + region + ".amazonaws.com/"
	}}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:              "aws",
		DisplayName:     "Amazon Web Services",
		Hosts:           c.hosts,
		Version:         Version,
		Namespaces:      []string{"aws-secret"},
		SignIn:          sdk.SignIn{AuthMethods: []string{"aws"}},
		ReadOnlyTargets: []string{listSecrets},
		Units: []sdk.UnitKind{
			{
				ID: UnitSecrets, SubScope: subScopeAccount, Required: true,
				Produces:    []record.Type{record.TypeSecretEntry},
				Permissions: []string{listPermission},
			},
			{
				ID: UnitSecretAccess, SubScope: subScopeAccount,
				Produces:    []record.Type{record.TypeUsage},
				Permissions: []string{listPermission},
			},
		},
		Config: []sdk.ConfigField{
			{Name: configAccountID, Help: "the 12-digit AWS account ID", Required: true},
			{
				Name: configRegions, Required: true, List: true,
				Help: "comma-separated regions to read, such as eu-west-1,us-east-1",
			},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeSecretEntry: {
				"region": sdk.AttrString, "rotation_enabled": sdk.AttrBool,
				"last_rotated": sdk.AttrString, "next_rotation": sdk.AttrString,
				"owning_service": sdk.AttrString, "primary_region": sdk.AttrString,
			},
		},
	}
}

func instance(unitID string) record.Unit {
	return record.Unit(unitID + "/" + subScopeAccount)
}

type settings struct {
	account string
	regions []string
}

func parseConfig(config map[string]string) (settings, error) {
	account := config[configAccountID]
	if !accountPattern.MatchString(account) {
		return settings{}, fmt.Errorf("account_id %q is not a 12-digit AWS account ID", account)
	}
	var regions []string
	// Read the list the way ingestion compares it, so that two ways of writing
	// the same regions count as the same source.
	for region := range strings.SplitSeq(config[configRegions], ",") {
		region = strings.ToLower(strings.TrimSpace(region))
		if region == "" {
			continue
		}
		if !regionPattern.MatchString(region) {
			return settings{}, fmt.Errorf("region %q is not an AWS region such as eu-west-1", region)
		}
		if !slices.Contains(regions, region) {
			regions = append(regions, region)
		}
	}
	if len(regions) == 0 {
		return settings{}, fmt.Errorf("regions names no AWS region; give at least one, such as eu-west-1")
	}
	return settings{account: account, regions: regions}, nil
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request) (*scan, error) {
	config, err := parseConfig(req.Config)
	if err != nil {
		return nil, err
	}
	return &scan{
		Run: fetch.Run{Ctx: ctx}, settings: config, endpoint: c.endpoint,
		client: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep, Classify: classify},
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
	}{{UnitSecrets, (*scan).secrets}, {UnitSecretAccess, (*scan).access}} {
		if !slices.Contains(req.Scope, instance(step.id)) {
			continue
		}
		if err := s.Unit(instance(step.id), func() error { return step.enumerate(s) }); err != nil {
			return err
		}
	}
	return nil
}

// Check implements sdk.Connector. It asks each region for one secret. Both
// units need the same permission.
func (c *Connector) Check(ctx context.Context, req sdk.Request) ([]sdk.Prediction, error) {
	s, err := c.newScan(ctx, req)
	if err != nil {
		return nil, err
	}
	var probeErr error
	for _, region := range s.regions {
		if _, probeErr = s.page(region, "", 1); probeErr != nil {
			break
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return []sdk.Prediction{
		predict(instance(UnitSecrets), probeErr), predict(instance(UnitSecretAccess), probeErr),
	}, nil
}

func predict(unit record.Unit, err error) sdk.Prediction {
	switch {
	case err == nil:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessSufficient}
	case fetch.HasStatus(err, http.StatusUnauthorized):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "AWS did not accept the credentials: check that they are valid, have not " +
				"expired and that every configured region is enabled for the account",
		}
	case fetch.HasStatus(err, http.StatusForbidden):
		return sdk.Prediction{
			Unit: unit, Access: sdk.AccessInsufficient,
			Detail: "allow " + listPermission + " in every configured region",
		}
	default:
		return sdk.Prediction{Unit: unit, Access: sdk.AccessUndetermined, Detail: err.Error()}
	}
}

// classify turns an AWS error type, such as AccessDeniedException, into an HTTP
// status, because AWS sends these errors as HTTP 400. A refused credential
// becomes 401 and a refused action 403, so that Check can tell them apart. A
// scan treats both as a missing permission. It reads no other field of the
// response.
func classify(status int, body []byte) int {
	var answer struct {
		Type string `json:"__type"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return status
	}
	_, errorType, found := strings.Cut(answer.Type, "#")
	if !found {
		errorType = answer.Type
	}
	switch errorType {
	case "AccessDeniedException":
		return http.StatusForbidden
	case "UnrecognizedClientException", "InvalidSignatureException", "ExpiredTokenException",
		"IncompleteSignature", "MissingAuthenticationToken":
		return http.StatusUnauthorized
	case "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded":
		return http.StatusTooManyRequests
	default:
		return status
	}
}

// hosts returns the Secrets Manager host of each region, or nil if the settings
// are invalid.
func (c *Connector) hosts(config map[string]string) []string {
	checked, err := parseConfig(config)
	if err != nil {
		return nil
	}
	hosts := make([]string, 0, len(checked.regions))
	for _, region := range checked.regions {
		hosts = append(hosts, fetch.Hosts(c.endpoint(region))...)
	}
	return hosts
}
