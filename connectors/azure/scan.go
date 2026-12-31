package azure

import (
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// unitPlan sets the order of the units. contents is set for per-vault units,
// and enumerate for the others. probe is how Check tries a unit that does not
// use the vault list.
var unitPlan = []struct {
	id        string
	contents  *collection
	enumerate func(*scan) error
	probe     func(*scan) error
}{
	{UnitVaults, nil, (*scan).accessPolicies, nil},
	{UnitSecrets, &secretCollection, nil, nil},
	{UnitKeys, &keyCollection, nil, nil},
	{UnitCertificates, &certificateCollection, nil, nil},
	{UnitRoleAssignments, nil, (*scan).roleAssignments, (*scan).probeRoleAssignments},
	{UnitResourceIdentities, nil, (*scan).resourceIdentities, (*scan).probeResources},
	{UnitStorageAccounts, nil, (*scan).storageAccounts, (*scan).probeStorageAccounts},
}

// collection is one kind of object in a vault, and how it is recorded. policy
// is the access policy permission needed to read it.
type collection struct {
	object    string
	unitID    string
	kind      string
	namespace string
	class     record.EntryClass
	policy    string
}

var (
	secretCollection = collection{
		"secrets", UnitSecrets, kindSecret, namespaceSecret, record.ClassSecret, "secrets/list",
	}
	keyCollection = collection{
		"keys", UnitKeys, kindKey, namespaceKey, record.ClassKey, "keys/list and keys/get",
	}
	certificateCollection = collection{
		"certificates", UnitCertificates, kindCertificate, namespaceCertificate,
		record.ClassCertificate, "certificates/list and certificates/get",
	}
)

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset. use resets the fields of the current subscription.
type scan struct {
	fetch.Run
	settings
	client      *fetch.Client
	armBase     string
	vaultSuffix string
	// probeLimit limits one vault probe of Check.
	probeLimit time.Duration

	subscription string
	// vaultReads keeps each subscription's vault list, which discovery and the
	// units share.
	vaultReads map[string]vaultRead
	// contentsRequested is true if the scan asked for a per-vault unit, so that
	// discovery lists the vaults.
	contentsRequested bool

	current *assignmentList
	// scopesWarned keeps each unit to one warning about missing inherited
	// scopes.
	scopesWarned map[record.Unit]bool
	// inheritedRequested is true if the scan asked for
	// inherited_role_assignments. inheritedBy then keeps what each subscription
	// inherits.
	inheritedRequested bool
	inheritedBy        map[string]*inheritedPart
	// definitionsByID keeps each role definition read by its ID, so that it is
	// asked for only once.
	definitionsByID map[string]definitionRead
}

func (s *scan) use(subscription string) {
	s.subscription = strings.ToLower(subscription)
	s.current, s.scopesWarned = nil, map[record.Unit]bool{}
}
