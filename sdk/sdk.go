// Package sdk is the contract between Ilune and a connector.
//
// A connector reads one kind of source and turns what it finds into records.
// Its Metadata declares what it can produce. It reports results only by calling
// the Emitter it is given.
//
// A connector never writes files, talks to a database or gets credentials
// itself. The HTTP client in a Request is already authorised, and it reaches
// only the hosts that the user allowed.
package sdk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// Connector reads one kind of source.
type Connector interface {
	// Metadata describes the connector. It must return the same value on every call.
	Metadata() Metadata

	// Check makes read-only calls to predict whether the credential's
	// permissions are sufficient, for every unit kind that the connector
	// declares. It ignores the request's scope, so a check always shows the
	// whole picture.
	Check(ctx context.Context, req Request) ([]Prediction, error)

	// Discover reads the requested scope and emits what it finds. It must emit
	// exactly one coverage assertion for every unit instance in the scope. Once
	// ctx is cancelled, it must not start new requests to the provider.
	Discover(ctx context.Context, req Request, emit Emitter) error
}

// Request is one scan or check request.
type Request struct {
	// Config is the source configuration, checked against the connector's
	// ConfigFields, with defaults applied. It holds no secrets.
	Config map[string]string
	// Scope lists the coverage unit instances to enumerate.
	Scope []record.Unit
	// HTTP is an authorised client. It refuses a host that is not in the
	// source's hosts setting. A connector must make every request to the
	// provider through it.
	HTTP *http.Client
}

// Emitter receives a connector's results. It is safe to call from several
// goroutines. An error means that the line was rejected, and the connector
// should stop and return the error. ErrNotRequested from Instance is the
// exception.
type Emitter interface {
	Identity(record.Identity) error
	Credential(record.Credential) error
	SecretEntry(record.SecretEntry) error
	Relationship(record.Relationship) error
	Usage(record.Usage) error
	// Coverage says how completely one unit instance was read. Assert
	// record.StatusComplete only if every page was read, with no error, and
	// nothing was cut short or filtered out.
	//
	// Some reads only add detail to records already read, such as a key's
	// details, or role assignments that add access scopes. If such a read is
	// refused because a permission is missing or nothing is found, the unit can
	// still be complete. A warning must then name what is missing.
	//
	// After any other failure, at least one unit must be incomplete. The
	// conformance suite makes each request fail in turn to check this.
	Coverage(record.Assertion) error
	// Warn reports a problem that did not stop the scan. The message must not
	// contain credentials or sensitive data from the source.
	Warn(record.Warning) error
	// Instance announces one instance of a fan-out kind, such as one
	// subscription, and returns its unit. Call it before you emit anything into
	// the instance. It returns ErrNotRequested if the scan was not asked to
	// cover the instance.
	//
	// Announce every instance as soon as the discovery unit lists it, not only
	// when you are about to read it. If the connector stops early, the runtime
	// records each announced instance that has no assertion as failed, or as
	// skipped if the scan was cancelled. An instance that was never announced
	// would be missing from the run.
	//
	// Announcing an instance again returns the same unit.
	Instance(kind, id string) (record.Unit, error)
}

// ErrNotRequested is returned for a fan-out instance that the scan was not
// asked to cover. The connector skips it.
var ErrNotRequested = errors.New("the instance is not in the requested scope")

// Access is a prediction of whether a credential can enumerate a unit kind.
type Access string

// The access predictions.
const (
	AccessSufficient   Access = "sufficient"
	AccessInsufficient Access = "insufficient"
	AccessUndetermined Access = "undetermined"
)

// Prediction is the predicted coverage of one unit instance.
type Prediction struct {
	Unit   record.Unit
	Access Access
	// Detail explains the prediction and what the user can do, such as which
	// permission to grant. It must not contain secrets or sensitive data.
	Detail string
}

// AttrType is the type of a declared attribute.
type AttrType string

// The attribute types.
const (
	AttrString  AttrType = "string"
	AttrBool    AttrType = "bool"
	AttrNumber  AttrType = "number"
	AttrStrings AttrType = "strings"
	AttrRef     AttrType = "ref"
)

// ConfigField declares one source setting. A List setting is a comma-separated
// list, such as subscription IDs. Order and spaces do not matter, so two values
// with the same items are the same setting.
type ConfigField struct {
	Name     string
	Help     string
	Required bool
	Default  string
	List     bool
}

// UnitKind declares records that are read together and share one completeness
// status. Data that needs a different permission or API belongs in a different
// unit kind.
type UnitKind struct {
	ID string
	// SubScope is the part after the slash in the unit's name, such as "tenant"
	// in "applications/tenant". A fan-out kind has many instances, and SubScope
	// then says what each one is, such as "subscription".
	SubScope string
	// Produces lists the record types that the unit emits. The runtime rejects
	// a record of any other type.
	Produces []record.Type
	// Relationships lists the relationship types that the unit emits. Set it
	// if, and only if, the unit produces relationships. Ilune learns from it
	// which unit records owners, so that it judges ownership only where the
	// source has it.
	Relationships []record.Rel
	// Required unit kinds must be complete for a scan to count as complete.
	Required bool
	// Permissions lists the minimum source permissions the unit needs.
	Permissions []string
	// Fanout kinds have one instance for each sub-scope that the connector
	// finds at run time, such as each subscription.
	Fanout bool
	// DiscoveredBy is the unit kind that lists a fan-out kind's instances.
	// Requesting a fan-out kind requests that unit too.
	DiscoveredBy string
	// AbsentWhenUnlisted means that if the discovery unit reads its whole list
	// and an instance is not in it, that instance no longer exists in the
	// source. Set it only if the source still lists an instance that the
	// connector can no longer access. Otherwise losing access would look like
	// deletion. If it is false, a retired instance keeps its records as last
	// read.
	//
	// If it is true, Ilune can mark the records of a retired instance as absent,
	// if the conditions below are met. The deletion threshold stops Ilune from
	// retiring too many instances at once. An instance that it holds back keeps
	// its records too.
	//
	// An instance can also disappear together with its parent, such as a vault
	// in a subscription that the connector can no longer see. So Ilune marks the
	// records absent only if every other fan-out kind with the same discovery
	// unit, and without this field, meets all of these:
	//
	//   - it was requested as a whole in the run
	//   - it lost no instance in the run, whether retired or held back
	//   - it has no instance that was retired after this instance was last
	//     listed and is still retired (once such an instance is listed
	//     again, it no longer counts, because what it holds is visible
	//     again)
	//
	// Otherwise the records stay. An instance retired in an earlier run is not
	// marked later. If there is no other such kind, Ilune cannot tell a deleted
	// instance from one whose parent was lost. So set this field only if the
	// listing has no parent level.
	AbsentWhenUnlisted bool
}

// Instance returns the unit's name, such as "applications/tenant". For a
// fan-out kind it returns kind/*, which means every instance.
func (u UnitKind) Instance() record.Unit {
	if u.Fanout {
		return record.Unit(u.ID + "/*")
	}
	return record.Unit(u.ID + "/" + u.SubScope)
}

// InstanceOf returns the instance of a fan-out kind for one sub-scope, such as
// a subscription ID. The ID is lower-cased, as unit names are.
func (u UnitKind) InstanceOf(id string) record.Unit {
	return record.Unit(u.ID + "/" + strings.ToLower(id))
}

// SignIn says how the runtime signs in to a connector's source. The runtime
// does the signing in. The connector only declares what it accepts.
type SignIn struct {
	// AuthMethods lists the authentication methods that the connector accepts,
	// such as "azure". A source entry for this connector may use any credential
	// type of these methods.
	AuthMethods []string
	// CredentialType is the credential type that a generated source entry uses
	// if no other is asked for, such as "workload_identity". It must belong to
	// one of AuthMethods. It is empty if the connector recommends none.
	CredentialType string
	// Audiences maps a host to the token audience to request for it, if that is
	// not the host itself. A key is a host name, or "*." and a domain, which
	// matches every host under that domain.
	Audiences map[string]string
}

// Metadata describes a connector.
type Metadata struct {
	// ID is the stable connector identifier, such as "entra".
	ID          string
	DisplayName string
	Version     string
	// Namespaces lists the key namespaces the connector's records use.
	Namespaces []string
	// IdentityKinds lists the identity kinds that the connector emits. The
	// runtime rejects an identity of any other kind.
	IdentityKinds []string
	Units         []UnitKind
	Config        []ConfigField
	// Attributes declares, per record type, every attribute the connector may
	// emit. An undeclared attribute is rejected.
	Attributes map[record.Type]map[string]AttrType
	SignIn     SignIn
	// ReadOnlyPosts lists path endings, such as "/secret-id-accessor/lookup",
	// of requests that only read but that the provider offers only as a POST.
	// The runtime refuses every other request that is not a GET or HEAD, except
	// those that ReadOnlyTargets allows.
	ReadOnlyPosts []string
	// ReadOnlyTargets lists operations, such as "secretsmanager.ListSecrets",
	// for providers that use the AWS JSON protocol. That protocol sends every
	// call as a POST and names the operation in the X-Amz-Target header. The
	// runtime allows a POST if the header is one of these operations.
	ReadOnlyTargets []string
	// Hosts returns the hosts that a source with these settings is read from. A
	// generated source entry puts them in its hosts setting. Each one is a host
	// name, or "*." and a domain for hosts that are only found during a scan.
	// Hosts returns nil if the settings give no host. Leave the field nil if
	// the connector cannot say.
	Hosts func(settings map[string]string) []string
}

var (
	idPattern        = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	subScopePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	namespacePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	dataTypes        = []record.Type{
		record.TypeIdentity, record.TypeCredential, record.TypeSecretEntry,
		record.TypeRelationship, record.TypeUsage,
	}
	attrTypes = []AttrType{AttrString, AttrBool, AttrNumber, AttrStrings, AttrRef}
)

// UnitKindOf returns the declared unit kind that a unit belongs to. That is the
// kind with exactly this unit, or the fan-out kind it is an instance of.
// kind/*, which asks for every instance, belongs to none. Ingest, the runtime
// and the conformance suite all use this rule.
func (m Metadata) UnitKindOf(unit record.Unit) (UnitKind, bool) {
	if strings.HasSuffix(string(unit), "/*") {
		return UnitKind{}, false
	}
	for _, kind := range m.Units {
		if kind.Fanout && kind.ID == unit.Kind() {
			return kind, true
		}
		if !kind.Fanout && kind.Instance() == unit {
			return kind, true
		}
	}
	return UnitKind{}, false
}

// DiscoveryOf returns the unit kind that lists a fan-out kind's instances.
func (m Metadata) DiscoveryOf(kind UnitKind) (UnitKind, bool) {
	for _, declared := range m.Units {
		if declared.ID == kind.DiscoveredBy {
			return declared, true
		}
	}
	return UnitKind{}, false
}

// Validate reports every way the metadata breaks the connector contract.
func (m Metadata) Validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	if !idPattern.MatchString(m.ID) {
		add("id %q must be lower-case letters, digits and underscores", m.ID)
	}
	if m.DisplayName == "" || m.Version == "" {
		add("display name and version are required")
	}
	if len(m.Namespaces) == 0 {
		add("at least one key namespace is required")
	}
	for _, namespace := range m.Namespaces {
		if !namespacePattern.MatchString(namespace) {
			add("namespace %q must be lower-case letters, digits and hyphens", namespace)
		}
	}
	problems = append(problems, m.unitProblems()...)
	problems = append(problems, m.readOnlyPostProblems()...)
	problems = append(problems, m.readOnlyTargetProblems()...)
	problems = append(problems, m.SignIn.problems()...)
	problems = append(problems, m.declarationProblems()...)
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("invalid metadata for connector %q: %s", m.ID, strings.Join(problems, "; "))
}

var audienceHostPattern = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

func (s SignIn) problems() []string {
	var problems []string
	if len(s.AuthMethods) == 0 {
		problems = append(problems, "sign-in must name at least one authentication method")
	}
	for _, method := range s.AuthMethods {
		if !idPattern.MatchString(method) {
			problems = append(problems,
				fmt.Sprintf("authentication method %q must be lower-case letters, digits and "+
					"underscores", method))
		}
	}
	if s.CredentialType != "" && !idPattern.MatchString(s.CredentialType) {
		problems = append(problems,
			fmt.Sprintf("credential type %q must be lower-case letters, digits and underscores",
				s.CredentialType))
	}
	return append(problems, s.audienceProblems()...)
}

func (s SignIn) audienceProblems() []string {
	var problems []string
	for host, audience := range s.Audiences {
		if !audienceHostPattern.MatchString(host) || audience == "" {
			problems = append(problems,
				fmt.Sprintf("audience for %q needs a host or *.domain and a value", host))
		}
	}
	return problems
}

func (m Metadata) readOnlyPostProblems() []string {
	var problems []string
	for _, suffix := range m.ReadOnlyPosts {
		if !strings.HasPrefix(suffix, "/") || len(suffix) < 2 || strings.ContainsAny(suffix, "?#") {
			problems = append(problems,
				fmt.Sprintf("read-only POST %q must be a path suffix starting with /", suffix))
		}
	}
	return problems
}

var targetPattern = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$`)

func (m Metadata) readOnlyTargetProblems() []string {
	var problems []string
	for _, target := range m.ReadOnlyTargets {
		if !targetPattern.MatchString(target) {
			problems = append(problems,
				fmt.Sprintf("read-only target %q must be an operation such as service.Operation",
					target))
		}
	}
	return problems
}

func (m Metadata) unitProblems() []string {
	if len(m.Units) == 0 {
		return []string{"at least one coverage unit kind is required"}
	}
	var problems []string
	kinds := map[string]UnitKind{}
	for _, unit := range m.Units {
		if _, seen := kinds[unit.ID]; seen {
			problems = append(problems, fmt.Sprintf("unit %q is declared twice", unit.ID))
		}
		kinds[unit.ID] = unit
		problems = append(problems, unit.problems()...)
	}
	return append(problems, fanoutProblems(m.Units, kinds)...)
}

// fanoutProblems checks that each fan-out kind names a discovery unit. Every
// other unit must produce records, but a discovery unit need not, because it
// can just list instances.
func fanoutProblems(units []UnitKind, kinds map[string]UnitKind) []string {
	var problems []string
	discovers := map[string]bool{}
	for _, unit := range units {
		if !unit.Fanout {
			continue
		}
		discovers[unit.DiscoveredBy] = true
		if discovery, ok := kinds[unit.DiscoveredBy]; !ok || discovery.Fanout {
			problems = append(problems, fmt.Sprintf(
				"fan-out unit %q needs a discovery unit, a declared unit that is not fan-out", unit.ID))
		}
	}
	for _, unit := range units {
		if len(unit.Produces) == 0 && !discovers[unit.ID] {
			problems = append(problems, fmt.Sprintf("unit %q produces no record types", unit.ID))
		}
	}
	return problems
}

func (u UnitKind) problems() []string {
	var problems []string
	if !idPattern.MatchString(u.ID) || !subScopePattern.MatchString(u.SubScope) {
		problems = append(problems, fmt.Sprintf("unit %q needs a valid id and a sub-scope", u.ID))
	}
	if u.AbsentWhenUnlisted && !u.Fanout {
		problems = append(problems, fmt.Sprintf(
			"unit %q is absent when unlisted, which only a fan-out unit can be", u.ID))
	}
	for _, produced := range u.Produces {
		if !slices.Contains(dataTypes, produced) {
			problems = append(problems,
				fmt.Sprintf("unit %q produces %q, which is not a data record", u.ID, produced))
		}
	}
	return append(problems, u.relationshipProblems()...)
}

// relationshipProblems checks that a unit declares relationship types if, and
// only if, it produces relationships.
func (u UnitKind) relationshipProblems() []string {
	var problems []string
	produces := slices.Contains(u.Produces, record.TypeRelationship)
	switch {
	case produces && len(u.Relationships) == 0:
		problems = append(problems,
			fmt.Sprintf("unit %q produces relationships but declares no relationship types", u.ID))
	case !produces && len(u.Relationships) > 0:
		problems = append(problems,
			fmt.Sprintf("unit %q declares relationship types but produces no relationships", u.ID))
	}
	for _, rel := range u.Relationships {
		if !slices.Contains(record.Rels, rel) {
			problems = append(problems,
				fmt.Sprintf("unit %q declares relationship type %q, which does not exist", u.ID, rel))
		}
	}
	return problems
}

// Emits reports whether the unit declares relationships of the type.
func (u UnitKind) Emits(rel record.Rel) bool {
	return slices.Contains(u.Relationships, rel)
}

func (m Metadata) declarationProblems() []string {
	var problems []string
	seen := map[string]bool{}
	for _, field := range m.Config {
		if !idPattern.MatchString(field.Name) || seen[field.Name] {
			problems = append(problems,
				fmt.Sprintf("config field %q needs a valid, unique name", field.Name))
		}
		seen[field.Name] = true
	}
	for recordType, attributes := range m.Attributes {
		if !slices.Contains(dataTypes, recordType) {
			problems = append(problems,
				fmt.Sprintf("attributes declared for %q, which is not a data record", recordType))
		}
		for name, attrType := range attributes {
			if !slices.Contains(attrTypes, attrType) {
				problems = append(problems,
					fmt.Sprintf("attribute %q has unknown type %q", name, attrType))
			}
		}
	}
	return problems
}
