// Package record defines the Ilune record schema. A discovery stream is
// newline-delimited JSON, one line for each record.
//
// A stream is a header, then data records, coverage assertions and warnings,
// then a trailer. Connector output, the CLI's output file and ingestion all use
// the same lines.
package record

import (
	"strings"
	"time"
)

// SchemaVersion is the version of the record schema this package implements.
// Version 0 carries no compatibility guarantee.
const SchemaVersion = "0"

// Type names the kind of a stream line.
type Type string

// The line types of a record stream.
const (
	TypeHeader       Type = "header"
	TypeIdentity     Type = "identity"
	TypeCredential   Type = "credential"
	TypeSecretEntry  Type = "secret_entry"
	TypeRelationship Type = "relationship"
	TypeUsage        Type = "usage"
	TypeCoverage     Type = "coverage"
	TypeWarning      Type = "warning"
	TypeTrailer      Type = "trailer"
)

// Line is one line of a record stream.
type Line interface {
	// LineType returns the type the value represents.
	LineType() Type
	// Validate reports every way the line breaks the schema.
	Validate() error
}

// Unit identifies a coverage unit instance as "kind/sub-scope", such as
// "applications/tenant". Every data record belongs to exactly one. The
// sub-scope of a fan-out kind is named at run time, such as a subscription ID.
// A header's scope requests every such instance as "kind/*".
type Unit string

// Kind returns the unit's kind, the part before the slash.
func (u Unit) Kind() string {
	kind, _, _ := strings.Cut(string(u), "/")
	return kind
}

// Category says what an identity is used for.
type Category string

// The identity categories.
const (
	CategoryWorkload    Category = "workload"
	CategoryApplication Category = "application"
	CategoryUnknown     Category = "unknown"
)

// SourceState is the state that the source reports for an identity. It is
// separate from whether the record is still in the inventory.
type SourceState string

// The source states of an identity.
const (
	SourceStateEnabled     SourceState = "enabled"
	SourceStateDisabled    SourceState = "disabled"
	SourceStateSoftDeleted SourceState = "soft_deleted"
	SourceStateUnknown     SourceState = "unknown"
)

// Origin says who defined an identity. Set it only from what the source says.
type Origin string

// The origins of an identity.
const (
	OriginInternal   Origin = "internal"
	OriginThirdParty Origin = "third_party"
	OriginPlatform   Origin = "platform"
	OriginUnknown    Origin = "unknown"
)

// CredentialKind is the form a credential takes.
type CredentialKind string

// The credential kinds.
const (
	CredentialSecret      CredentialKind = "secret"
	CredentialCertificate CredentialKind = "certificate"
	CredentialKey         CredentialKind = "key"
	CredentialToken       CredentialKind = "token"
)

// CredentialState is whether a credential can currently be used.
type CredentialState string

// The credential states.
const (
	CredentialActive       CredentialState = "active"
	CredentialInactive     CredentialState = "inactive"
	CredentialStateUnknown CredentialState = "unknown"
)

// Values of expiry for a credential without an expiry time. Any other value
// must be an RFC 3339 timestamp.
const (
	ExpiryNone    = "none"
	ExpiryUnknown = "unknown"
)

// RefKind says what a reference points at.
type RefKind string

// The reference kinds.
const (
	RefIdentity        RefKind = "identity"
	RefHuman           RefKind = "human"
	RefGroup           RefKind = "group"
	RefResource        RefKind = "resource"
	RefDefinition      RefKind = "definition"
	RefExternalSubject RefKind = "external_subject"
)

// Rel is a relationship type. Adding one is a schema change.
type Rel string

// The relationship types.
const (
	RelInstanceOf       Rel = "instance_of"
	RelAuthenticatesVia Rel = "authenticates_via"
	RelOwnedBy          Rel = "owned_by"
	RelFederatedWith    Rel = "federated_with"
	RelAssignedTo       Rel = "assigned_to"
	RelHasPermission    Rel = "has_permission"
)

// Rels lists every relationship type.
var Rels = []Rel{
	RelInstanceOf, RelAuthenticatesVia, RelOwnedBy, RelFederatedWith, RelAssignedTo, RelHasPermission,
}

// Status says how completely a connector read a coverage unit instance.
type Status string

// The coverage statuses. Only after StatusComplete can a record that was not
// seen be treated as gone.
const (
	StatusComplete Status = "complete"
	StatusPartial  Status = "partial"
	StatusFailed   Status = "failed"
	StatusSkipped  Status = "skipped"
)

// Outcome is the result of a whole scan run.
type Outcome string

// The run outcomes.
const (
	OutcomeComplete             Outcome = "complete"
	OutcomeCompleteWithWarnings Outcome = "complete_with_warnings"
	OutcomePartial              Outcome = "partial"
	OutcomeFailed               Outcome = "failed"
	OutcomeCancelled            Outcome = "cancelled"
)

// Ref points at an object by its key. The connector may not have read that
// object, so a Ref can carry its display name. A reference to a person also
// carries one contact identifier, such as a user principal name.
type Ref struct {
	Key         string  `json:"key"`
	RefKind     RefKind `json:"ref_kind,omitempty"`
	DisplayName string  `json:"display_name,omitempty"`
	Contact     string  `json:"contact,omitempty"`
	// AccountState is the state of a person's account at scan time, if the
	// source states it. Only a reference to a human has it.
	AccountState AccountState `json:"account_state,omitempty"`
}

// AccountState is the state of a person's account at scan time.
type AccountState string

// Account states.
const (
	AccountEnabled  AccountState = "enabled"
	AccountDisabled AccountState = "disabled"
	AccountDeleted  AccountState = "deleted"
)

// ConnectorInfo identifies the connector that produced a stream.
type ConnectorInfo struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// Header is the first line of a stream.
type Header struct {
	Type      Type              `json:"type"`
	Schema    string            `json:"schema"`
	Connector ConnectorInfo     `json:"connector"`
	Runtime   string            `json:"runtime"`
	Source    map[string]string `json:"source"`
	Scope     []Unit            `json:"scope"`
	StartedAt time.Time         `json:"started_at"`
	// Origin is where the scanner says it ran. Ilune does not verify it.
	Origin *ScanOrigin `json:"origin,omitempty"`
}

// ScanOrigin is where a scanner says it ran: the machine, and in CI the job.
// The server cannot verify either, so it shows them as reported.
type ScanOrigin struct {
	Hostname string `json:"hostname,omitempty"`
	// CIJobURL links to the CI job that ran the scan, as an http or https URL.
	CIJobURL string `json:"ci_job_url,omitempty"`
}

// Limits on a scan origin's fields, in characters.
const (
	MaxHostnameLength = 255
	MaxCIJobURLLength = 2048
)

// Identity is a principal that can authenticate or be granted access, or the
// definition such principals are created from.
type Identity struct {
	Type        Type           `json:"type"`
	Key         string         `json:"key"`
	Unit        Unit           `json:"unit"`
	Kind        string         `json:"kind"`
	Category    Category       `json:"category"`
	Agent       bool           `json:"agent"`
	DisplayName string         `json:"display_name"`
	SourceState SourceState    `json:"source_state"`
	Origin      Origin         `json:"origin"`
	CreatedAt   *time.Time     `json:"created_at,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// Credential is metadata about something that authenticates. It never holds the
// secret value. Identifiers holds only identifiers that are not secret.
//
// A Holder of kind RefHuman (a machine token owned by a person) or RefResource
// (a credential without an identity) is provisional. Its shape may change
// incompatibly until more connectors have used it.
type Credential struct {
	Type        Type              `json:"type"`
	Key         string            `json:"key"`
	Unit        Unit              `json:"unit"`
	Kind        CredentialKind    `json:"kind"`
	Holder      Ref               `json:"holder"`
	CreatedAt   *time.Time        `json:"created_at,omitempty"`
	Expiry      string            `json:"expiry"`
	State       CredentialState   `json:"state"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Attributes  map[string]any    `json:"attributes,omitempty"`
}

// SecretEntry describes an entry in a secret store, such as a secret in a vault
// or secrets manager. It never holds the stored value. Store is the resource
// that holds the entry. This type is provisional, so its shape may change in
// ways that break compatibility, until connectors have used it.
//
// Class says what kind of thing the entry holds, using the same words for every
// store. KeyInfo and Certificate describe the public properties of a key or
// certificate, if the store reports them.
//
// AccessScopes are the keys of the scopes whose grants reach the entry, from
// the entry itself outwards. A grant on one of them gives access to the entry
// if the grant's Access includes the entry's class.
//
// InheritedAccessUnread means that in this run the connector could not read the
// scopes above the store's account, so AccessScopes may be missing some of
// them. Ingestion then keeps the scopes that the stored record has and this run
// does not. It adds them to AccessScopes and also lists them in
// EarlierAccessScopes. A connector leaves EarlierAccessScopes empty, and
// ingestion replaces any value that a valid line has there. Both fields are
// optional.
type SecretEntry struct {
	Type                  Type              `json:"type"`
	Key                   string            `json:"key"`
	Unit                  Unit              `json:"unit"`
	Kind                  string            `json:"kind"`
	Class                 EntryClass        `json:"class"`
	Store                 Ref               `json:"store"`
	DisplayName           string            `json:"display_name"`
	CreatedAt             *time.Time        `json:"created_at,omitempty"`
	UpdatedAt             *time.Time        `json:"updated_at,omitempty"`
	Expiry                string            `json:"expiry"`
	State                 CredentialState   `json:"state"`
	KeyInfo               *EntryKey         `json:"key_info,omitempty"`
	Certificate           *EntryCertificate `json:"certificate,omitempty"`
	AccessScopes          []string          `json:"access_scopes,omitempty"`
	InheritedAccessUnread bool              `json:"inherited_access_unread,omitempty"`
	EarlierAccessScopes   []string          `json:"earlier_access_scopes,omitempty"`
	Attributes            map[string]any    `json:"attributes,omitempty"`
}

// EntryClass is what a secret-store entry holds.
type EntryClass string

// The entry classes. Access to a secret means reading its value. Access to a
// key means using it to decrypt, sign, unwrap or release. Access to a
// certificate means reading its private key.
const (
	ClassSecret      EntryClass = "secret"
	ClassKey         EntryClass = "key"
	ClassCertificate EntryClass = "certificate"
)

// EntryClasses lists every entry class.
var EntryClasses = []EntryClass{ClassSecret, ClassKey, ClassCertificate}

// KeyAlgorithm is the family of a key, such as RSA, whatever name the store
// uses.
type KeyAlgorithm string

// The key algorithms.
const (
	KeyRSA       KeyAlgorithm = "rsa"
	KeyEC        KeyAlgorithm = "ec"
	KeySymmetric KeyAlgorithm = "symmetric"
)

// EntryKey is the public description of a key, or of a certificate's key. Size
// is in bits. Curve is the JOSE name of an elliptic curve, such as P-256. A nil
// flag means that the store does not report it.
type EntryKey struct {
	Algorithm      KeyAlgorithm `json:"algorithm"`
	Size           int          `json:"size,omitempty"`
	Curve          string       `json:"curve,omitempty"`
	HardwareBacked *bool        `json:"hardware_backed,omitempty"`
	Exportable     *bool        `json:"exportable,omitempty"`
}

// EntryCertificate is the public description of a certificate. Subject and
// Issuer are distinguished names in RFC 4514 form. SignatureAlgorithm is the
// name that Go's crypto/x509 gives it, such as SHA256-RSA. Renewable says
// whether the store can renew the certificate itself, as it can a self-signed
// one. AutoRenew says whether it is set to do so. A nil flag means that the
// store does not report it.
type EntryCertificate struct {
	Subject            string   `json:"subject,omitempty"`
	AltNames           []string `json:"alt_names,omitempty"`
	Issuer             string   `json:"issuer,omitempty"`
	SignatureAlgorithm string   `json:"signature_algorithm,omitempty"`
	Renewable          *bool    `json:"renewable,omitempty"`
	AutoRenew          *bool    `json:"auto_renew,omitempty"`
}

// Relationship is a typed link from one key to another. Only a has_permission
// relationship has Access. It lists the classes of secret-store entry that the
// grant gives access to in the scope it points at. The connector decides which
// classes those are.
type Relationship struct {
	Type       Type           `json:"type"`
	Key        string         `json:"key"`
	Unit       Unit           `json:"unit"`
	Rel        Rel            `json:"rel"`
	From       Ref            `json:"from"`
	To         Ref            `json:"to"`
	Access     []EntryClass   `json:"access,omitempty"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// Usage is the latest known activity of an identity or credential. Key is the
// key of that subject. A nil LastUsedAt means no activity within Window. It
// does not mean that the subject was never used.
type Usage struct {
	Type       Type       `json:"type"`
	Key        string     `json:"key"`
	Unit       Unit       `json:"unit"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Basis      string     `json:"basis"`
	Window     string     `json:"window"`
}

// ReasonUnreachable is the coverage reason for a unit whose source did not
// respond at all. An error response does not count.
const ReasonUnreachable = "unreachable"

// Cause says why a source could not be reached. It comes from a fixed list, so
// that no transport error text, address or response can reach a record.
type Cause string

// The causes of an unreachable source.
const (
	CauseConnectionRefused Cause = "connection_refused"
	CauseDNS               Cause = "dns"
	CauseTLSUntrusted      Cause = "tls_untrusted"
	CauseTimeout           Cause = "timeout"
)

// Causes lists every cause.
var Causes = []Cause{CauseConnectionRefused, CauseDNS, CauseTLSUntrusted, CauseTimeout}

// Assertion says how completely one coverage unit instance was read. Reason is
// required unless Status is StatusComplete. Cause is optional, and only allowed
// with ReasonUnreachable.
type Assertion struct {
	Unit   Unit   `json:"unit"`
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	Cause  Cause  `json:"cause,omitempty"`
}

// Coverage is the stream line that carries an Assertion.
type Coverage struct {
	Type Type `json:"type"`
	Assertion
}

// MaxTextLength is the most characters kept of any text from the source. Anyone
// with modest rights in the source can set such text. The runtime and ingestion
// cut longer text with Bounded. They never refuse it for its length.
const MaxTextLength = 4096

// Warning reports a problem that did not stop the scan. Message must already
// be redacted.
type Warning struct {
	Type    Type   `json:"type"`
	Code    string `json:"code"`
	Unit    Unit   `json:"unit,omitempty"`
	Message string `json:"message"`
	Count   int    `json:"count"`
}

// Trailer is the last line of a stream. A stream without one is incomplete.
type Trailer struct {
	Type       Type         `json:"type"`
	Records    map[Type]int `json:"records"`
	Coverage   []Assertion  `json:"coverage"`
	Warnings   int          `json:"warnings"`
	FinishedAt time.Time    `json:"finished_at"`
	Outcome    Outcome      `json:"outcome"`
}

// LineType implements Line.
func (Header) LineType() Type { return TypeHeader }

// LineType implements Line.
func (Identity) LineType() Type { return TypeIdentity }

// LineType implements Line.
func (Credential) LineType() Type { return TypeCredential }

// LineType implements Line.
func (SecretEntry) LineType() Type { return TypeSecretEntry }

// LineType implements Line.
func (Relationship) LineType() Type { return TypeRelationship }

// LineType implements Line.
func (Usage) LineType() Type { return TypeUsage }

// LineType implements Line.
func (Coverage) LineType() Type { return TypeCoverage }

// LineType implements Line.
func (Warning) LineType() Type { return TypeWarning }

// LineType implements Line.
func (Trailer) LineType() Type { return TypeTrailer }
