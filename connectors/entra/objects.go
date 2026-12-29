package entra

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// These types hold only the Graph fields that Ilune reads. They have no field
// for a secret value, such as secretText, or for a password hint, which is the
// start of the secret. Both are dropped when the response is decoded.

type passwordCredential struct {
	KeyID         string     `json:"keyId"`
	StartDateTime *time.Time `json:"startDateTime"`
	EndDateTime   *time.Time `json:"endDateTime"`
}

type keyCredential struct {
	KeyID               string     `json:"keyId"`
	Type                string     `json:"type"`
	Usage               string     `json:"usage"`
	CustomKeyIdentifier string     `json:"customKeyIdentifier"`
	StartDateTime       *time.Time `json:"startDateTime"`
	EndDateTime         *time.Time `json:"endDateTime"`
}

// guid is the ID of a directory object, application, tenant or role, in lower
// case. Graph does not promise that two of its lists spell an ID the same way,
// and the Azure connector lower-cases these IDs too.
//
// The IDs of grants and role assignments stay strings, because their case can
// tell two of them apart. A credential's key ID stays a string, so that people
// see it as Graph spells it.
type guid string

// UnmarshalText implements encoding.TextUnmarshaler.
func (g *guid) UnmarshalText(text []byte) error {
	*g = guid(strings.ToLower(string(text)))
	return nil
}

// directoryScope is "/" or a path that ends in the ID of an object, which is
// lower-cased like a guid.
type directoryScope string

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *directoryScope) UnmarshalText(text []byte) error {
	path := string(text)
	id := strings.LastIndex(path, "/") + 1
	*d = directoryScope(path[:id] + strings.ToLower(path[id:]))
	return nil
}

// In a list, Graph sets @odata.type for derived types, such as agent identity
// blueprints.

type application struct {
	ODataType           string               `json:"@odata.type"`
	ID                  guid                 `json:"id"`
	AppID               guid                 `json:"appId"`
	DisplayName         string               `json:"displayName"`
	CreatedDateTime     *time.Time           `json:"createdDateTime"`
	SignInAudience      string               `json:"signInAudience"`
	PublisherDomain     string               `json:"publisherDomain"`
	IsDisabled          *bool                `json:"isDisabled"`
	PasswordCredentials []passwordCredential `json:"passwordCredentials"`
	KeyCredentials      []keyCredential      `json:"keyCredentials"`
}

type servicePrincipal struct {
	ODataType              string               `json:"@odata.type"`
	ID                     guid                 `json:"id"`
	AppID                  guid                 `json:"appId"`
	DisplayName            string               `json:"displayName"`
	ServicePrincipalType   string               `json:"servicePrincipalType"`
	AccountEnabled         *bool                `json:"accountEnabled"`
	AppOwnerOrganizationID guid                 `json:"appOwnerOrganizationId"`
	PasswordCredentials    []passwordCredential `json:"passwordCredentials"`
	KeyCredentials         []keyCredential      `json:"keyCredentials"`
}

type agentIdentity struct {
	ID                       guid       `json:"id"`
	DisplayName              string     `json:"displayName"`
	AccountEnabled           *bool      `json:"accountEnabled"`
	CreatedDateTime          *time.Time `json:"createdDateTime"`
	AgentIdentityBlueprintID guid       `json:"agentIdentityBlueprintId"`
}

type agentUser struct {
	ID               guid       `json:"id"`
	DisplayName      string     `json:"displayName"`
	AccountEnabled   *bool      `json:"accountEnabled"`
	CreatedDateTime  *time.Time `json:"createdDateTime"`
	IdentityParentID guid       `json:"identityParentId"`
}

type appRole struct {
	ID    guid   `json:"id"`
	Value string `json:"value"`
}

// resource holds what is needed to name the permissions granted on a service
// principal.
type resource struct {
	AppID       guid      `json:"appId"`
	DisplayName string    `json:"displayName"`
	AppRoles    []appRole `json:"appRoles"`
}

type owner struct {
	ODataType         string `json:"@odata.type"`
	ID                guid   `json:"id"`
	DisplayName       string `json:"displayName"`
	UserPrincipalName string `json:"userPrincipalName"`
	// Graph returns AccountEnabled only with User.Read.All or
	// Directory.Read.All.
	AccountEnabled *bool `json:"accountEnabled"`
}

type federatedCredential struct {
	ID        guid     `json:"id"`
	Issuer    string   `json:"issuer"`
	Subject   string   `json:"subject"`
	Audiences []string `json:"audiences"`
}

type appRoleAssignment struct {
	ID                  string `json:"id"`
	AppRoleID           guid   `json:"appRoleId"`
	ResourceID          guid   `json:"resourceId"`
	ResourceDisplayName string `json:"resourceDisplayName"`
}

type roleDefinition struct {
	ID           guid   `json:"id"`
	DisplayName  string `json:"displayName"`
	IsPrivileged bool   `json:"isPrivileged"`
}

type roleAssignment struct {
	ID               string         `json:"id"`
	PrincipalID      guid           `json:"principalId"`
	RoleDefinitionID guid           `json:"roleDefinitionId"`
	DirectoryScopeID directoryScope `json:"directoryScopeId"`
}

type permissionGrant struct {
	ID          string `json:"id"`
	ClientID    guid   `json:"clientId"`
	ResourceID  guid   `json:"resourceId"`
	ConsentType string `json:"consentType"`
	PrincipalID guid   `json:"principalId"`
	Scope       string `json:"scope"`
}

type signInActivity struct {
	LastSignInDateTime *time.Time `json:"lastSignInDateTime"`
}

type servicePrincipalActivity struct {
	AppID              guid            `json:"appId"`
	LastSignInActivity *signInActivity `json:"lastSignInActivity"`
}

type credentialActivity struct {
	AppID                    guid            `json:"appId"`
	KeyID                    string          `json:"keyId"`
	CredentialOrigin         string          `json:"credentialOrigin"`
	ServicePrincipalObjectID guid            `json:"servicePrincipalObjectId"`
	SignInActivity           *signInActivity `json:"signInActivity"`
}

const (
	odataUser                    = "#microsoft.graph.user"
	odataGroup                   = "#microsoft.graph.group"
	odataApplication             = "#microsoft.graph.application"
	odataServicePrincipal        = "#microsoft.graph.servicePrincipal"
	odataAgentBlueprint          = "#microsoft.graph.agentIdentityBlueprint"
	odataAgentIdentity           = "#microsoft.graph.agentIdentity"
	odataAgentBlueprintPrincipal = "#microsoft.graph.agentIdentityBlueprintPrincipal"
	typeApplication              = "Application"
	typeManagedIdentity          = "ManagedIdentity"
	keyTypeCertificate           = "AsymmetricX509Cert"
	consentPrincipal             = "Principal"
	originServicePrincipal       = "servicePrincipal"
	defaultAccessRoleID          = "00000000-0000-0000-0000-000000000000"
	microsoftGraphAppID          = "00000003-0000-0000-c000-000000000000"
	adSynchronizationAppID       = "6bf85cfa-ac8a-4be5-b5de-425a0d0dc016"
	rootDirectoryScope           = "/"
	directoryScopeDisplayName    = "directory"
)

// microsoftTenants are the tenants that own Microsoft's own applications, which
// are marked as part of the platform.
var microsoftTenants = []guid{
	"f8cdef31-a31e-4b4a-93e4-5f571e91255a", // Microsoft Services
	"72f988bf-86f1-41af-91ab-2d7cd011db47", // Microsoft
}

// credentialState says whether a credential can be used at the time of the
// scan. One that has not started yet is inactive, even if it has no end date.
func credentialState(start, end *time.Time, now time.Time) record.CredentialState {
	if start != nil && now.Before(*start) {
		return record.CredentialInactive
	}
	if end == nil {
		return record.CredentialStateUnknown
	}
	if now.After(*end) {
		return record.CredentialInactive
	}
	return record.CredentialActive
}

func expiry(end *time.Time) string {
	if end == nil {
		return record.ExpiryUnknown
	}
	return end.UTC().Format(time.RFC3339)
}

const (
	sha1ThumbprintBytes   = 20
	sha256ThumbprintBytes = 32
)

// thumbprint turns customKeyIdentifier into the usual hexadecimal thumbprint.
// The field can hold any bytes, so it returns "" unless they are as long as a
// SHA-1 or SHA-256 digest.
func thumbprint(customKeyIdentifier string) string {
	raw, err := base64.StdEncoding.DecodeString(customKeyIdentifier)
	if err != nil || (len(raw) != sha1ThumbprintBytes && len(raw) != sha256ThumbprintBytes) {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(raw))
}

// certificateThumbprint returns "" for a key that is not a certificate, because
// its customKeyIdentifier is not a thumbprint.
func certificateThumbprint(key keyCredential) string {
	if key.Type != keyTypeCertificate {
		return ""
	}
	return thumbprint(key.CustomKeyIdentifier)
}

func credentialKind(key keyCredential) record.CredentialKind {
	if key.Type == keyTypeCertificate {
		return record.CredentialCertificate
	}
	return record.CredentialKey
}

func validFrom(start *time.Time) map[string]any {
	if start == nil {
		return nil
	}
	return map[string]any{"valid_from": start.UTC().Format(time.RFC3339)}
}
