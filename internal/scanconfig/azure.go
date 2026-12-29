package scanconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodAzure signs in to Microsoft Entra ID and sends a bearer token.
const AuthMethodAzure = "azure"

// Credential types for signing in to Microsoft Entra ID.
const (
	TypeAzureCLI          = "azure_cli"
	TypeManagedIdentity   = "managed_identity"
	TypeWorkloadIdentity  = "workload_identity"
	TypeClientCertificate = "client_certificate"
	TypeClientSecret      = "client_secret"
)

const settingTenantID = "tenant_id"

// tenantKeyed lists the integrations that use the tenant ID in their identity
// keys. Sign-in also accepts a domain name, but azure and entra could then
// build different keys for the same identity.
var tenantKeyed = []string{"azure", "entra"}

// azureGUID matches a tenant ID or a subscription ID.
var azureGUID = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// CheckTenantID refuses a tenant_id that is not a GUID, for integrations that
// use it in identity keys. Other integrations can have any value. The error
// does not show the value, because it could come from an environment variable.
func CheckTenantID(integration, tenant string) error {
	if !slices.Contains(tenantKeyed, integration) || azureGUID.MatchString(tenant) {
		return nil
	}
	return errors.New(settingTenantID + " must be the tenant ID, a GUID such as " +
		"00000000-0000-0000-0000-000000000000, not a domain name. The Microsoft Entra admin " +
		"center shows it under Overview as Tenant ID")
}

// tenantID applies CheckTenantID to a source's settings. A placeholder gives a
// warning, not an error.
func (r *reader) tenantID(
	values map[string]entry, settings map[string]string, path string, meta sdk.Metadata,
) {
	tenant, set := settings[settingTenantID]
	if !set {
		return
	}
	err := CheckTenantID(meta.ID, tenant)
	if err == nil {
		return
	}
	at := resolve(values[settingTenantID].value)
	if isPlaceholder(tenant) {
		r.warn(at, "%s.%s still holds a placeholder; replace it with the tenant ID before "+
			"scanning", path, settingTenantID)
		return
	}
	r.fail(at, "%s.%v", path, err)
}

// settingSubscriptions is the setting that limits an azure scan to certain
// subscriptions.
const settingSubscriptions = "subscriptions"

// CheckSubscriptions refuses an azure source's subscriptions setting if an item
// is not a subscription ID. The error names the first such item. Empty items
// and spaces around an item are allowed, because the connector ignores them. An
// empty value means every subscription. Other integrations can have any value.
func CheckSubscriptions(integration, subscriptions string) error {
	if integration != "azure" {
		return nil
	}
	for id := range strings.SplitSeq(subscriptions, ",") {
		id = strings.TrimSpace(id)
		// The API joins problems with "; ". If an item contained "; ", the web
		// app would show one problem as two.
		if strings.Contains(id, ";") {
			return errors.New(settingSubscriptions + " must separate subscription IDs with " +
				"commas, not semicolons")
		}
		if id != "" && !azureGUID.MatchString(id) {
			return fmt.Errorf("%s lists %q, which is not a subscription ID, a GUID such as "+
				"00000000-0000-0000-0000-000000000000", settingSubscriptions, id)
		}
	}
	return nil
}

// subscriptions applies CheckSubscriptions to a source's settings. A
// placeholder gives a warning, but any other bad item is an error. The error
// does not show a value that came from an environment variable.
func (r *reader) subscriptions(
	values map[string]entry, settings map[string]string, path string, meta sdk.Metadata,
) {
	list, set := settings[settingSubscriptions]
	if !set || CheckSubscriptions(meta.ID, list) == nil {
		return
	}
	typed, placeholders := withoutPlaceholders(list)
	err := CheckSubscriptions(meta.ID, typed)
	at := resolve(values[settingSubscriptions].value)
	switch {
	case err != nil && at.Value != list:
		r.fail(at, "%s.%s holds an item that is not a subscription ID; the value is not "+
			"shown, as an environment variable supplied it", path, settingSubscriptions)
	case err != nil:
		r.fail(at, "%s.%v", path, err)
	case placeholders:
		r.warn(at, "%s.%s still holds a placeholder; replace it with subscription IDs or "+
			"remove it before scanning", path, settingSubscriptions)
	}
}

// withoutPlaceholders removes placeholders, such as "<ID>", from a
// comma-separated list. It reports whether it removed any.
func withoutPlaceholders(list string) (string, bool) {
	var kept []string
	dropped := false
	for item := range strings.SplitSeq(list, ",") {
		if isPlaceholder(strings.TrimSpace(item)) {
			dropped = true
			continue
		}
		kept = append(kept, item)
	}
	return strings.Join(kept, ","), dropped
}

// tokenRefreshMargin is how long before expiry Ilune replaces a token.
const tokenRefreshMargin = 2 * time.Minute

// azureSettings holds the settings of every azure credential type. Each type
// uses only some of them.
type azureSettings struct {
	ClientID        string      `yaml:"client_id"`
	CertificateFile string      `yaml:"certificate_file"`
	SecretEnv       string      `yaml:"secret_env"`
	Token           issuedToken `yaml:",inline"`
}

func clientID(optional bool) field {
	return field{name: "client_id", required: !optional}
}

var azureTypes = map[string]credentialType{
	TypeAzureCLI: azureType(nil,
		func(tenant string, _ azureSettings, _ *http.Client) (azcore.TokenCredential, error) {
			return azidentity.NewAzureCLICredential(
				&azidentity.AzureCLICredentialOptions{TenantID: tenant})
		}),
	TypeManagedIdentity: azureType([]field{clientID(true)},
		// Managed identity uses the SDK's own transport. Its endpoint is on the
		// machine itself, and on Service Fabric MSAL accepts only a plain
		// *http.Transport.
		func(tenant string, s azureSettings, _ *http.Client) (azcore.TokenCredential, error) {
			options := &azidentity.ManagedIdentityCredentialOptions{}
			if s.ClientID != "" {
				options.ID = azidentity.ClientID(s.ClientID)
			}
			credential, err := azidentity.NewManagedIdentityCredential(options)
			if err != nil {
				return nil, err
			}
			return tenantBound{credential: credential, tenant: tenant}, nil
		}),
	TypeWorkloadIdentity: workloadIdentityType(),
	TypeClientCertificate: azureType(
		[]field{clientID(false), {name: "certificate_file", required: true}}, clientCertificate),
	TypeClientSecret: azureType(
		[]field{clientID(false), {name: "secret_env", required: true}}, clientSecret),
}

// azureType makes a credential type that signs in with exactly the credential
// that build returns. It never searches the environment for another one.
func azureType(
	settings []field,
	build func(tenant string, s azureSettings, login *http.Client) (azcore.TokenCredential, error),
) credentialType {
	return credentialType{
		authMethod: AuthMethodAzure, settings: settings,
		parse: func(c Credential) (buildSigner, error) {
			settings, err := decodeSettings[azureSettings](c)
			if err != nil {
				return nil, err
			}
			return func(p Source, audiences map[string]string, base http.RoundTripper) (Signer, error) {
				tenant := p.Settings[settingTenantID]
				if tenant == "" {
					return nil, fmt.Errorf("settings must set %s", settingTenantID)
				}
				credential, err := build(tenant, settings, signInServiceClient(base))
				if err != nil {
					return nil, err
				}
				return &bearerSigner{
					tokens: newCachedTokens(credential, time.Now), audiences: audiences,
				}, nil
			}, nil
		},
	}
}

// workloadIdentityType signs in with a federated token. Kubernetes provides it
// in a file, and a CI system in an environment variable.
func workloadIdentityType() credentialType {
	kind := azureType([]field{clientID(false)},
		func(tenant string, s azureSettings, login *http.Client) (azcore.TokenCredential, error) {
			options, err := entraOptions(login)
			if err != nil {
				return nil, err
			}
			if s.Token.Env == "" {
				return azidentity.NewWorkloadIdentityCredential(
					&azidentity.WorkloadIdentityCredentialOptions{
						ClientOptions: options,
						TenantID:      tenant, ClientID: s.ClientID, TokenFilePath: s.Token.File,
					})
			}
			assertion := func(context.Context) (string, error) { return s.Token.read() }
			return azidentity.NewClientAssertionCredential(tenant, s.ClientID, assertion,
				&azidentity.ClientAssertionCredentialOptions{ClientOptions: options})
		})
	kind.token = true
	return kind
}

// entraOptions makes the Azure SDK sign in only at login.microsoftonline.com.
// SECURITY.md names that host, because a source's hosts setting does not list
// it. entraHost gives a clear error if an environment variable would change the
// host. Setting Cloud is a second safeguard, in case the SDK reads
// AZURE_AUTHORITY_HOST differently from entraHost.
func entraOptions(login *http.Client) (azcore.ClientOptions, error) {
	if err := entraHost(os.Getenv); err != nil {
		return azcore.ClientOptions{}, err
	}
	return azcore.ClientOptions{Transport: login, Cloud: cloud.AzurePublic}, nil
}

// entraHost returns an error if an environment variable would make the Azure
// SDK sign in at a host other than login.microsoftonline.com.
// AZURE_REGIONAL_AUTHORITY_NAME and MSAL_FORCE_REGION would do that even when
// entraOptions sets the cloud.
func entraHost(getenv func(string) string) error {
	public := strings.TrimSuffix(cloud.AzurePublic.ActiveDirectoryAuthorityHost, "/")
	authority := getenv("AZURE_AUTHORITY_HOST")
	force := getenv("MSAL_FORCE_REGION")
	var name string
	switch {
	case authority != "" && !strings.EqualFold(strings.TrimSuffix(authority, "/"), public):
		name = "AZURE_AUTHORITY_HOST"
	case getenv("AZURE_REGIONAL_AUTHORITY_NAME") != "":
		name = "AZURE_REGIONAL_AUTHORITY_NAME"
	case force != "" && !strings.EqualFold(force, "DisableMsalForceRegion"):
		name = "MSAL_FORCE_REGION"
	default:
		return nil
	}
	return fmt.Errorf("%s is set, which would move the sign-in off login.microsoftonline.com, "+
		"the only Microsoft Entra ID host Ilune signs in at; unset it", name)
}

func clientCertificate(
	tenant string, s azureSettings, login *http.Client,
) (azcore.TokenCredential, error) {
	data, err := os.ReadFile(s.CertificateFile)
	if err != nil {
		return nil, fmt.Errorf("read the certificate file: %w", err)
	}
	certificates, key, err := azidentity.ParseCertificates(data, nil)
	if err != nil {
		return nil, fmt.Errorf("parse the certificate file %s: %w", s.CertificateFile, err)
	}
	options, err := entraOptions(login)
	if err != nil {
		return nil, err
	}
	return azidentity.NewClientCertificateCredential(tenant, s.ClientID, certificates, key,
		&azidentity.ClientCertificateCredentialOptions{ClientOptions: options})
}

func clientSecret(
	tenant string, s azureSettings, login *http.Client,
) (azcore.TokenCredential, error) {
	secret := os.Getenv(s.SecretEnv)
	if secret == "" {
		return nil, fmt.Errorf("environment variable %s is not set", s.SecretEnv)
	}
	options, err := entraOptions(login)
	if err != nil {
		return nil, err
	}
	return azidentity.NewClientSecretCredential(tenant, s.ClientID, secret,
		&azidentity.ClientSecretCredentialOptions{ClientOptions: options})
}

// tenantBound refuses a token from any tenant but the source's. A managed
// identity always signs in to its own tenant. Without this check, Ilune could
// read that tenant and store the results under the tenant that the source
// names.
type tenantBound struct {
	credential azcore.TokenCredential
	tenant     string
}

func (t tenantBound) GetToken(
	ctx context.Context, options policy.TokenRequestOptions,
) (azcore.AccessToken, error) {
	token, err := t.credential.GetToken(ctx, options)
	if err != nil {
		return token, err
	}
	issued, err := tokenTenant(token.Token)
	if err != nil {
		return azcore.AccessToken{}, err
	}
	if !strings.EqualFold(issued, t.tenant) {
		return azcore.AccessToken{}, otherTenantError{fmt.Errorf("the managed identity signs "+
			"in to tenant %s, but the source's tenant_id is %q; set tenant_id to %s, or use a "+
			"credential that signs in to the tenant to scan", issued, t.tenant, issued)}
	}
	return token, nil
}

// otherTenantError means that a managed identity's token is for a tenant other
// than the source's.
type otherTenantError struct{ error }

// errUnknownTenant means that Ilune cannot tell which tenant a managed
// identity's token is for. Ilune refuses such a token.
var errUnknownTenant = errors.New("cannot tell which tenant the managed identity's token is for")

// tokenTenant returns the tenant in the tid claim of an access token. It does
// not check the signature, because the token comes from the machine's own
// metadata service.
func tokenTenant(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("%w: it is not a signed JWT (%d parts)", errUnknownTenant, len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: decode its payload: %w", errUnknownTenant, err)
	}
	var claims struct {
		Tenant string `json:"tid"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: read its claims: %w", errUnknownTenant, err)
	}
	if claims.Tenant == "" {
		return "", fmt.Errorf("%w: it has no tid claim", errUnknownTenant)
	}
	return claims.Tenant, nil
}

type tokenSource interface {
	Token(ctx context.Context, scope string) (string, error)
}

// bearerSigner adds a Microsoft Entra token to each request. The token's
// audience depends on the request's host.
type bearerSigner struct {
	tokens    tokenSource
	audiences map[string]string
}

func (b *bearerSigner) Sign(request *http.Request) error {
	host := request.URL.Hostname()
	token, err := b.tokens.Token(request.Context(), audience(host, b.audiences)+"/.default")
	if err != nil {
		failure := fmt.Errorf("obtain a token for %q: %w", host, err)
		return &fetch.SignInError{Err: markRefused(azureRefused(err), failure)}
	}
	request.Header.Set("Authorization", "Bearer "+token)
	return nil
}

// azureRefused reports whether another sign-in cannot help. Entra ID or the
// managed identity endpoint refused the credential, or the managed identity
// belongs to another tenant. azidentity keeps only the text of a failure that
// got no answer, so only an answer can be a refusal.
func azureRefused(err error) bool {
	if errors.As(err, new(otherTenantError)) {
		return true
	}
	var failed *azidentity.AuthenticationFailedError
	if !errors.As(err, &failed) || failed.RawResponse == nil {
		return false
	}
	// A body that cannot be read holds no code, so the status decides.
	body, err := runtime.Payload(failed.RawResponse)
	if err != nil {
		body = nil
	}
	return refusedAnswer(failed.RawResponse.StatusCode, errorCode(body))
}

// audience returns the token audience for a host. It uses the one that the
// connector declares for the host, or for the closest domain above it. If there
// is none, the audience is the host itself.
func audience(host string, audiences map[string]string) string {
	if declared, ok := audiences[host]; ok {
		return declared
	}
	best, bestDomain := "", ""
	for pattern, declared := range audiences {
		domain, ok := strings.CutPrefix(pattern, "*.")
		if ok && strings.HasSuffix(host, "."+domain) && len(domain) > len(bestDomain) {
			best, bestDomain = declared, domain
		}
	}
	if best != "" {
		return best
	}
	return "https://" + host
}

// cachedTokens reuses a token until shortly before it expires. Some credential
// types, such as the Azure CLI, are slow and have no cache of their own.
// Callers of one scope take turns, so that they share the token that the first
// of them gets.
type cachedTokens struct {
	credential azcore.TokenCredential
	now        func() time.Time

	mu     sync.Mutex
	scopes map[string]*scopeToken
}

// scopeToken is the cached token of one scope. Only the caller whose turn it is
// can use token. A channel holds the turn, so that a caller can stop waiting
// for it.
type scopeToken struct {
	turn  chan struct{}
	token azcore.AccessToken
}

func newCachedTokens(credential azcore.TokenCredential, now func() time.Time) *cachedTokens {
	return &cachedTokens{credential: credential, now: now, scopes: map[string]*scopeToken{}}
}

func (c *cachedTokens) Token(ctx context.Context, scope string) (string, error) {
	cached := c.scope(scope)
	select {
	case cached.turn <- struct{}{}:
		defer func() { <-cached.turn }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if c.now().Add(tokenRefreshMargin).Before(cached.token.ExpiresOn) {
		return cached.token.Token, nil
	}
	token, err := c.credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		return "", err
	}
	cached.token = token
	return token.Token, nil
}

func (c *cachedTokens) scope(name string) *scopeToken {
	c.mu.Lock()
	defer c.mu.Unlock()
	cached, ok := c.scopes[name]
	if !ok {
		cached = &scopeToken{turn: make(chan struct{}, 1)}
		c.scopes[name] = cached
	}
	return cached
}
