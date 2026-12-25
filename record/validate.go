package record

import (
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	// keyPattern refuses an ID that ends in a slash, such as "entra-object:t/",
	// which a connector would build from an empty object ID.
	keyPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]*:.*[^/]$`)
	unitPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*/[a-z0-9][a-z0-9_-]*$`)
	// scopePattern also allows kind/*, every instance of a fan-out kind.
	scopePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*/([a-z0-9][a-z0-9_-]*|\*)$`)
	// hostnamePattern is printable ASCII without spaces, so that a reported
	// host has no control characters.
	hostnamePattern = regexp.MustCompile(`^[!-~]+$`)
	// ciJobURLPattern is an absolute http or https URL in printable ASCII.
	ciJobURLPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]+)?([/?#][!-~]*)?$`)
)

// An error keeps at most maxProblems problems, and each one shows at most
// maxQuotedLength characters of a value or field name from the line. A crafted
// line can hold millions of invalid values, under field names that are
// megabytes long. maxErrorLength limits a decoding error from encoding/json,
// which quotes what it could not decode.
const (
	maxProblems     = 10
	maxQuotedLength = 64
	maxErrorLength  = 256
)

// checker collects the problems in one line, so that the caller sees them all
// at once. Above maxProblems, it only counts them.
type checker struct {
	problems []string
	more     int
}

func (c *checker) addf(format string, args ...any) {
	if len(c.problems) == maxProblems {
		c.more++
		return
	}
	for i, arg := range args {
		args[i] = quotable(arg)
	}
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// quotable shortens a string that goes into a problem message, because it comes
// from the line. An ellipsis shows where it was cut.
func quotable(arg any) any {
	value := reflect.ValueOf(arg)
	if value.Kind() != reflect.String {
		return arg
	}
	text := value.String()
	if bounded := boundTo(text, maxQuotedLength); bounded != text {
		return strings.ToValidUTF8(bounded, "\uFFFD") + "…"
	}
	return arg
}

// choices are the values a field allows. They are not from the line, so they
// are listed in full.
type choices []string

func (c choices) String() string { return strings.Join(c, ", ") }

func (c *checker) lineType(got, want Type) {
	if got != want {
		c.addf("type is %q, want %q", got, want)
	}
}

func (c *checker) required(field, value string) {
	if value == "" {
		c.addf("%s is required", field)
	}
}

func (c *checker) timestamp(field string, value time.Time) {
	if value.IsZero() {
		c.addf("%s is required", field)
	}
}

// MaxKeyLength is the longest key, in bytes. PostgreSQL refuses an index entry
// over about 2,700 bytes, and keys are indexed, so a longer key would only fail
// when the run is stored. Keys that connectors build from the source's names,
// such as an OpenID Connect issuer and subject, are far shorter.
const MaxKeyLength = 2048

// key checks the "namespace:id" form that makes a key unique across sources.
func (c *checker) key(field, value string) {
	if len(value) > MaxKeyLength {
		c.addf("%s is %d bytes long, more than the limit of %d", field, len(value), MaxKeyLength)
		return
	}
	if !keyPattern.MatchString(value) {
		c.addf("%s %q is not a key of the form namespace:id, or its id ends in a slash", field, value)
	}
}

func (c *checker) unit(field string, value Unit) {
	if !unitPattern.MatchString(string(value)) {
		c.addf("%s %q is not a coverage unit of the form kind/sub-scope", field, value)
	}
}

func (c *checker) ref(field string, value Ref, allowed ...RefKind) {
	c.key(field+".key", value.Key)
	oneOf(c, field+".ref_kind", value.RefKind, allowed...)
	switch {
	case value.AccountState == "":
	case value.RefKind != RefHuman:
		c.addf("%s.account_state is set, but only a human reference has one", field)
	default:
		oneOf(c, field+".account_state", value.AccountState,
			AccountEnabled, AccountDisabled, AccountDeleted)
	}
}

var refKinds = []RefKind{
	RefIdentity, RefHuman, RefGroup, RefResource, RefDefinition, RefExternalSubject,
}

// attributes checks that each attribute is a string, a bool, a number, a list
// of strings or a reference, whether a connector built it or it was decoded
// from JSON.
func (c *checker) attributes(attributes map[string]any) {
	for _, name := range slices.Sorted(maps.Keys(attributes)) {
		c.attribute("attributes."+name, attributes[name])
	}
}

func (c *checker) attribute(field string, value any) {
	switch typed := value.(type) {
	case string, bool, int, int64, float64:
	case []string:
		c.listLength(field, len(typed))
	case []any:
		c.attributeList(field, typed)
	case Ref:
		c.ref(field, typed, refKinds...)
	case map[string]any:
		c.attributeRef(field, typed)
	default:
		c.addf("%s is a %T, which is not an attribute value", field, value)
	}
}

// MaxListItems is the most items that a list attribute may have. Real lists,
// such as a grant's scopes or a role's audiences, have a few hundred at most. A
// list of empty strings takes about ten times its JSON size in memory, so this
// limits what one line can cost.
const MaxListItems = 10_000

func (c *checker) listLength(field string, length int) bool {
	if length > MaxListItems {
		c.addf("%s lists %d items, more than the limit of %d", field, length, MaxListItems)
		return false
	}
	return true
}

func (c *checker) attributeList(field string, items []any) {
	if !c.listLength(field, len(items)) {
		return
	}
	for _, item := range items {
		if _, ok := item.(string); !ok {
			c.addf("%s holds a %T; a list attribute holds text only", field, item)
		}
	}
}

// attributeRef checks a reference as JSON decodes it.
func (c *checker) attributeRef(field string, value map[string]any) {
	var ref Ref
	var kind, state string
	texts := map[string]*string{
		"key": &ref.Key, "ref_kind": &kind, "display_name": &ref.DisplayName,
		"contact": &ref.Contact, "account_state": &state,
	}
	for _, name := range slices.Sorted(maps.Keys(value)) {
		text, isText := value[name].(string)
		target, known := texts[name]
		if !known || !isText {
			c.addf("%s.%s is not a reference field holding text", field, name)
			continue
		}
		*target = text
	}
	// Ref leaves out an empty account state, but this map writes it, and the
	// schema refuses it.
	if value["account_state"] == "" {
		c.addf("%s.account_state is empty", field)
	}
	ref.RefKind, ref.AccountState = RefKind(kind), AccountState(state)
	c.ref(field, ref, refKinds...)
}

func (c *checker) assertion(field string, value Assertion) {
	c.unit(field+".unit", value.Unit)
	oneOf(c, field+".status", value.Status,
		StatusComplete, StatusPartial, StatusFailed, StatusSkipped)
	if value.Status != StatusComplete && value.Reason == "" {
		c.addf("%s.reason is required when status is %q", field, value.Status)
	}
	c.cause(field, value)
}

// cause checks an assertion's cause. Only an incomplete unit whose source could
// not be reached may have one.
func (c *checker) cause(field string, value Assertion) {
	if value.Cause == "" {
		return
	}
	oneOf(c, field+".cause", value.Cause, Causes...)
	if value.Status == StatusComplete {
		c.addf("%s.cause is not allowed when status is %q", field, value.Status)
	}
	if value.Reason != ReasonUnreachable {
		c.addf("%s.cause is allowed only when reason is %q", field, ReasonUnreachable)
	}
}

func (c *checker) err(t Type) error {
	if len(c.problems) == 0 {
		return nil
	}
	problems := strings.Join(c.problems, "; ")
	if c.more > 0 {
		problems += fmt.Sprintf("; and %d more", c.more)
	}
	return fmt.Errorf("invalid %s line: %s", t, problems)
}

func oneOf[T ~string](c *checker, field string, value T, allowed ...T) {
	if slices.Contains(allowed, value) {
		return
	}
	names := make([]string, len(allowed))
	for i, a := range allowed {
		names[i] = string(a)
	}
	c.addf("%s is %q, want one of: %s", field, value, choices(names))
}

// Validate implements Line.
func (h Header) Validate() error {
	var c checker
	c.lineType(h.Type, TypeHeader)
	if h.Schema != SchemaVersion {
		c.addf("schema version %q is not supported; this build reads version %q",
			h.Schema, SchemaVersion)
	}
	c.required("connector.id", h.Connector.ID)
	c.required("connector.version", h.Connector.Version)
	c.required("runtime", h.Runtime)
	c.timestamp("started_at", h.StartedAt)
	if len(h.Scope) == 0 {
		c.addf("scope must name at least one coverage unit")
	}
	for i, u := range h.Scope {
		if !scopePattern.MatchString(string(u)) {
			c.addf("scope[%d] %q is not a coverage unit of the form kind/sub-scope or kind/*", i, u)
		}
	}
	if h.Origin != nil {
		c.origin(*h.Origin)
	}
	return c.err(TypeHeader)
}

// Validate checks a scan origin the same way as Header.Validate, so that a
// scanner can leave out a value that would get the header refused.
func (o ScanOrigin) Validate() error {
	var c checker
	c.origin(o)
	return c.err(TypeHeader)
}

// origin checks what a scanner reports about where it ran. The UI shows both
// fields, so their form and length are limited.
func (c *checker) origin(o ScanOrigin) {
	if o.Hostname == "" && o.CIJobURL == "" {
		c.addf("origin must name a hostname, a ci_job_url or both")
	}
	c.reported("origin.hostname", o.Hostname, MaxHostnameLength, hostnamePattern,
		"printable ASCII characters without spaces")
	c.reported("origin.ci_job_url", o.CIJobURL, MaxCIJobURLLength, ciJobURLPattern,
		"an http or https URL in printable ASCII")
}

func (c *checker) reported(field, value string, limit int, form *regexp.Regexp, want string) {
	if value != "" && (len(value) > limit || !form.MatchString(value)) {
		c.addf("%s must be %s, at most %d characters", field, want, limit)
	}
}

// Validate implements Line.
func (i Identity) Validate() error {
	var c checker
	c.lineType(i.Type, TypeIdentity)
	c.key("key", i.Key)
	c.unit("unit", i.Unit)
	c.required("kind", i.Kind)
	oneOf(&c, "category", i.Category,
		CategoryWorkload, CategoryApplication, CategoryUnknown)
	oneOf(&c, "source_state", i.SourceState,
		SourceStateEnabled, SourceStateDisabled, SourceStateSoftDeleted, SourceStateUnknown)
	oneOf(&c, "origin", i.Origin,
		OriginInternal, OriginThirdParty, OriginPlatform, OriginUnknown)
	c.attributes(i.Attributes)
	return c.err(TypeIdentity)
}

// Validate implements Line.
func (cr Credential) Validate() error {
	var c checker
	c.lineType(cr.Type, TypeCredential)
	c.key("key", cr.Key)
	c.unit("unit", cr.Unit)
	oneOf(&c, "kind", cr.Kind,
		CredentialSecret, CredentialCertificate, CredentialKey, CredentialToken)
	c.ref("holder", cr.Holder, RefIdentity, RefHuman, RefResource)
	oneOf(&c, "state", cr.State, CredentialActive, CredentialInactive, CredentialStateUnknown)
	if !validExpiry(cr.Expiry) {
		c.addf("expiry %q is not an RFC 3339 timestamp, %q or %q",
			cr.Expiry, ExpiryNone, ExpiryUnknown)
	}
	c.attributes(cr.Attributes)
	return c.err(TypeCredential)
}

// Validate implements Line.
func (s SecretEntry) Validate() error {
	var c checker
	c.lineType(s.Type, TypeSecretEntry)
	c.key("key", s.Key)
	c.unit("unit", s.Unit)
	c.required("kind", s.Kind)
	c.ref("store", s.Store, RefResource)
	c.required("display_name", s.DisplayName)
	oneOf(&c, "state", s.State, CredentialActive, CredentialInactive, CredentialStateUnknown)
	if !validExpiry(s.Expiry) {
		c.addf("expiry %q is not an RFC 3339 timestamp, %q or %q",
			s.Expiry, ExpiryNone, ExpiryUnknown)
	}
	oneOf(&c, "class", s.Class, EntryClasses...)
	c.entryKey(s.Class, s.KeyInfo)
	c.entryCertificate(s.Class, s.Certificate)
	access := c.scopes("access_scopes", s.AccessScopes)
	c.earlierScopes(s, access)
	c.attributes(s.Attributes)
	return c.err(TypeSecretEntry)
}

// MaxScopes is the most scopes that access_scopes or earlier_access_scopes may
// list. Real entries list a few. The limit caps the work that one line can
// cause.
const MaxScopes = 10_000

// scopes checks a list of scope keys. Each must be a key, with no repeats, and
// there may be at most MaxScopes. It returns them as a set, or nil if the list
// is over the limit and was not read.
func (c *checker) scopes(field string, scopes []string) map[string]struct{} {
	if len(scopes) > MaxScopes {
		c.addf("%s lists %d scopes, more than the limit of %d", field, len(scopes), MaxScopes)
		return nil
	}
	seen := make(map[string]struct{}, len(scopes))
	for i, scope := range scopes {
		item := fmt.Sprintf("%s[%d]", field, i)
		c.key(item, scope)
		if _, twice := seen[scope]; twice {
			c.addf("%s %q is listed more than once", item, scope)
		}
		seen[scope] = struct{}{}
	}
	return seen
}

// earlierScopes checks the scopes kept from an earlier read. Only an entry
// whose inherited access was not read may have them, and each must also be one
// of its access scopes. access is nil if access_scopes was over the limit.
func (c *checker) earlierScopes(s SecretEntry, access map[string]struct{}) {
	if len(s.EarlierAccessScopes) > 0 && !s.InheritedAccessUnread {
		c.addf("earlier_access_scopes is set, but inherited_access_unread is not")
	}
	if c.scopes("earlier_access_scopes", s.EarlierAccessScopes) == nil || access == nil {
		return
	}
	for i, scope := range s.EarlierAccessScopes {
		if _, ok := access[scope]; !ok {
			c.addf("earlier_access_scopes[%d] %q is not one of access_scopes", i, scope)
		}
	}
}

// entryKey checks a key's description. Only a key or a certificate has one, and
// only an elliptic-curve key has a curve.
func (c *checker) entryKey(class EntryClass, key *EntryKey) {
	if key == nil {
		return
	}
	if class != ClassKey && class != ClassCertificate {
		c.addf("key_info is set, but only a key or a certificate has one")
	}
	oneOf(c, "key_info.algorithm", key.Algorithm, KeyRSA, KeyEC, KeySymmetric)
	if key.Size < 0 {
		c.addf("key_info.size is %d, want 0 or more", key.Size)
	}
	if key.Curve != "" && key.Algorithm != KeyEC {
		c.addf("key_info.curve is set, but only an elliptic-curve key has one")
	}
}

// entryCertificate checks a certificate's description. Only a certificate entry
// has one, and no alternative name may be empty.
func (c *checker) entryCertificate(class EntryClass, certificate *EntryCertificate) {
	if certificate == nil {
		return
	}
	if class != ClassCertificate {
		c.addf("certificate is set, but only a certificate entry has one")
	}
	if slices.Contains(certificate.AltNames, "") {
		c.addf("certificate.alt_names holds an empty name")
	}
}

func validExpiry(value string) bool {
	if value == ExpiryNone || value == ExpiryUnknown {
		return true
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

// Validate implements Line.
func (r Relationship) Validate() error {
	var c checker
	c.lineType(r.Type, TypeRelationship)
	c.key("key", r.Key)
	c.unit("unit", r.Unit)
	oneOf(&c, "rel", r.Rel, Rels...)
	c.key("from.key", r.From.Key)
	if r.From.RefKind != "" {
		oneOf(&c, "from.ref_kind", r.From.RefKind, refKinds...)
	}
	// The schema does not allow account_state on from, although from and to
	// share the Ref type.
	if r.From.AccountState != "" {
		c.addf("from.account_state is set, but from has no account state")
	}
	c.ref("to", r.To, refKinds...)
	if r.Access != nil && r.Rel != RelHasPermission {
		c.addf("access is set, but only a has_permission relationship has any")
	}
	for i, class := range r.Access {
		oneOf(&c, fmt.Sprintf("access[%d]", i), class, EntryClasses...)
	}
	c.attributes(r.Attributes)
	return c.err(TypeRelationship)
}

// Validate implements Line.
func (u Usage) Validate() error {
	var c checker
	c.lineType(u.Type, TypeUsage)
	c.key("key", u.Key)
	c.unit("unit", u.Unit)
	c.required("basis", u.Basis)
	c.required("window", u.Window)
	return c.err(TypeUsage)
}

// Validate implements Line.
func (cv Coverage) Validate() error {
	var c checker
	c.lineType(cv.Type, TypeCoverage)
	c.assertion("coverage", cv.Assertion)
	return c.err(TypeCoverage)
}

// Validate implements Line.
func (w Warning) Validate() error {
	var c checker
	c.lineType(w.Type, TypeWarning)
	c.required("code", w.Code)
	c.required("message", w.Message)
	if w.Unit != "" {
		c.unit("unit", w.Unit)
	}
	if w.Count < 1 {
		c.addf("count is %d, want at least 1", w.Count)
	}
	return c.err(TypeWarning)
}

// Validate implements Line.
func (t Trailer) Validate() error {
	var c checker
	c.lineType(t.Type, TypeTrailer)
	c.timestamp("finished_at", t.FinishedAt)
	oneOf(&c, "outcome", t.Outcome, OutcomeComplete, OutcomeCompleteWithWarnings,
		OutcomePartial, OutcomeFailed, OutcomeCancelled)
	if t.Warnings < 0 {
		c.addf("warnings is %d, want 0 or more", t.Warnings)
	}
	for _, kind := range slices.Sorted(maps.Keys(t.Records)) {
		if count := t.Records[kind]; count < 0 {
			c.addf("records[%s] is %d, want 0 or more", kind, count)
		}
	}
	asserted := map[Unit]bool{}
	for i, a := range t.Coverage {
		c.assertion(fmt.Sprintf("coverage[%d]", i), a)
		if asserted[a.Unit] {
			c.addf("coverage[%d] asserts %s twice", i, a.Unit)
		}
		asserted[a.Unit] = true
	}
	return c.err(TypeTrailer)
}
