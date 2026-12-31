// Package azure is the Ilune connector for Azure. It reads the subscriptions of
// one tenant, their key vaults, access policies, role assignments, managed
// identities and storage accounts, and the metadata of secrets, keys and
// certificates. It only sends GET requests, and none of them returns a secret
// value or a private key.
package azure

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Version is the connector version.
const Version = "0.4.0"

// Coverage unit kinds. UnitSubscriptions lists the subscriptions, and also
// their vaults if a per-vault kind is requested. UnitSecrets, UnitKeys and
// UnitCertificates have one unit per vault, named after the vault, so that one
// unreadable vault leaves only its own units incomplete. The other fan-out
// kinds have one unit for each subscription, named by its ID.
const (
	UnitSubscriptions = "subscriptions"
	UnitVaults        = "vaults"
	UnitSecrets       = "secrets"
	UnitKeys          = "keys"
	UnitCertificates  = "certificates"
	// UnitRoleAssignments records Azure role assignments as grants.
	UnitRoleAssignments = "role_assignments"
	// UnitResourceIdentities records the managed identities resources run as.
	UnitResourceIdentities = "resource_identities"
	// UnitStorageAccounts records storage accounts' shared keys.
	UnitStorageAccounts = "storage_accounts"
	// UnitInheritedRoleAssignments records the role assignments that
	// subscriptions inherit from management groups and the root, once for the
	// whole tenant.
	UnitInheritedRoleAssignments = "inherited_role_assignments"
)

const (
	subScopeSubscription = "subscription"
	subScopeVault        = "vault"
	subScopeTenant       = "tenant"
	configTenantID       = "tenant_id"
	configSubscriptions  = "subscriptions"
	// maxParallelChecks limits the requests that Check has in flight. A check
	// asks a few lists of each subscription, and three lists and two items of
	// each vault. Azure allows 250 reads at once for each subscription of
	// Resource Manager, and 20,000 vault requests in 10 seconds for each
	// subscription. 16 at a time stay under both, even if each request takes
	// only 10 ms.
	// https://learn.microsoft.com/azure/azure-resource-manager/management/
	// request-limits-and-throttling
	// https://learn.microsoft.com/azure/key-vault/general/service-limits
	maxParallelChecks = 16
	// vaultProbeLimit is how long Check waits for one kind of object of a
	// vault: its list and one item. A vault answers in well under a second, and
	// without a limit one that does not answer would be tried 5 times for 60
	// seconds each.
	vaultProbeLimit = 30 * time.Second

	managementHost = "management.azure.com"
	// vaultAudience is the token audience of every vault's data plane, whatever
	// the vault's host name.
	vaultAudience = "https://vault.azure.net"
	vaultSuffix   = ".vault.azure.net"

	// armAPIVersion lists key vaults. Microsoft retires every Key Vault
	// management version before 2026-02-01 on 27 February 2027.
	armAPIVersion          = "2026-02-01"
	subscriptionAPIVersion = "2022-12-01"
	vaultAPIVersion        = "2025-07-01"
	// authorizationAPIVersion lists role assignments and role definitions.
	authorizationAPIVersion = "2022-04-01"
	// resourcesAPIVersion lists a subscription's resources.
	resourcesAPIVersion = "2021-04-01"
	// storageAPIVersion lists storage accounts.
	storageAPIVersion = "2023-05-01"
)

// Secret entry kinds.
//
//nolint:gosec // G101: kind names, not credentials.
const (
	kindSecret      = "azure.key_vault_secret"
	kindKey         = "azure.key_vault_key"
	kindCertificate = "azure.key_vault_certificate"
)

// Key namespaces.
const (
	namespaceSecret         = "azure-kv-secret"
	namespaceKey            = "azure-kv-key"
	namespaceCertificate    = "azure-kv-certificate"
	namespaceAccessPolicy   = "azure-kv-access-policy"
	namespaceRoleAssignment = "azure-role-assignment"
	namespaceAttachment     = "azure-attachment"
	namespaceStorageKey     = "azure-storage-key"
	// namespaceResource is for an Azure resource, identified by its lower-case
	// ID. It can be a vault, the scope of a role assignment, a resource with a
	// managed identity, or a storage account.
	namespaceResource = "azure-resource"
)

// kindStorageAccount is the only Azure resource recorded as an identity,
// because software can sign in as a storage account with its shared keys.
const kindStorageAccount = "azure.storage_account"

var guidPattern = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Connector reads Azure.
type Connector struct {
	// armBase is the Azure Resource Manager address. Tests point it at a fake.
	armBase string
	// vaultSuffix is how every vault host ends. Tests change it to match the
	// fake.
	vaultSuffix string
	// probeLimit limits one vault probe. Tests shorten it.
	probeLimit time.Duration
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
}

// New returns the Azure connector.
func New() *Connector {
	return &Connector{
		armBase: "https://" + managementHost, vaultSuffix: vaultSuffix,
		probeLimit: vaultProbeLimit, now: time.Now,
	}
}

// Metadata implements sdk.Connector.
func (c *Connector) Metadata() sdk.Metadata {
	return sdk.Metadata{
		ID:          "azure",
		DisplayName: "Microsoft Azure",
		Hosts: func(map[string]string) []string {
			return []string{managementHost, "*" + vaultSuffix}
		},
		Version: Version,
		Namespaces: []string{
			namespaceSecret, namespaceKey, namespaceCertificate, namespaceAccessPolicy,
			namespaceRoleAssignment, namespaceAttachment, namespaceStorageKey, namespaceResource,
		},
		IdentityKinds: []string{kindStorageAccount},
		SignIn: sdk.SignIn{
			AuthMethods: []string{"azure"},
			// A scanner in Azure signs in as its own identity, with no secret.
			CredentialType: "managed_identity",
			Audiences:      map[string]string{"*.vault.azure.net": vaultAudience},
		},
		Units: units(),
		Config: []sdk.ConfigField{
			{
				Name: configTenantID, Required: true,
				Help: "the ID of the Microsoft Entra tenant whose subscriptions to scan",
			},
			{
				Name: configSubscriptions, List: true,
				Help: "comma-separated subscription IDs to scan; empty scans every subscription " +
					"the identity can see",
			},
		},
		Attributes: map[record.Type]map[string]sdk.AttrType{
			record.TypeSecretEntry: {
				"vault":          sdk.AttrString,
				"not_before":     sdk.AttrString,
				"thumbprint":     sdk.AttrString,
				"recovery_level": sdk.AttrString,
				"key_ops":        sdk.AttrStrings,
			},
			record.TypeIdentity: {
				"allow_shared_key_access": sdk.AttrBool,
				"sas_expiration_period":   sdk.AttrString,
			},
			record.TypeRelationship: {
				"grant":                   sdk.AttrRef,
				"grant_kind":              sdk.AttrString,
				"principal_type":          sdk.AttrString,
				"assignment":              sdk.AttrString,
				"resource_type":           sdk.AttrString,
				"privileged":              sdk.AttrBool,
				"on_behalf_of":            sdk.AttrRef,
				"secret_permissions":      sdk.AttrStrings,
				"key_permissions":         sdk.AttrStrings,
				"certificate_permissions": sdk.AttrStrings,
			},
		},
	}
}

var (
	entryTypes  = []record.Type{record.TypeSecretEntry}
	policyTypes = []record.Type{record.TypeRelationship}
)

// units declares the units. Permissions lists the built-in Azure role that is
// enough for each, and the access policy permission for vaults that still use
// access policies.
//
// A vault's units are marked as gone when the vault is not listed. The Reader
// role lists all vaults in a subscription, even ones Ilune cannot read. So a
// vault missing from a complete list was deleted, or moved to a subscription
// that Ilune does not list.
func units() []sdk.UnitKind {
	dataPlane := func(id, policy string) sdk.UnitKind {
		return sdk.UnitKind{
			ID: id, SubScope: subScopeVault, Fanout: true, DiscoveredBy: UnitSubscriptions,
			AbsentWhenUnlisted: true, Produces: entryTypes,
			Permissions: []string{
				"Key Vault Reader (RBAC vaults)",
				policy + " in an access policy (access policy vaults)",
			},
		}
	}
	return []sdk.UnitKind{
		{
			ID: UnitSubscriptions, SubScope: subScopeTenant, Required: true,
			Permissions: []string{"Reader"},
		},
		{
			ID: UnitVaults, SubScope: subScopeSubscription, Fanout: true,
			DiscoveredBy: UnitSubscriptions, Required: true,
			Produces: policyTypes, Relationships: []record.Rel{record.RelHasPermission},
			Permissions: []string{"Reader"},
		},
		dataPlane(UnitSecrets, secretCollection.policy),
		dataPlane(UnitKeys, keyCollection.policy),
		dataPlane(UnitCertificates, certificateCollection.policy),
		resourceManager(UnitRoleAssignments, policyTypes, record.RelHasPermission),
		resourceManager(UnitResourceIdentities, policyTypes, record.RelAssignedTo),
		resourceManager(UnitStorageAccounts,
			[]record.Type{record.TypeIdentity, record.TypeCredential}),
		{
			ID: UnitInheritedRoleAssignments, SubScope: subScopeTenant,
			Produces: policyTypes, Relationships: []record.Rel{record.RelHasPermission},
			Permissions: []string{"Reader"},
		},
	}
}

// resourceManager declares a unit that reads one Resource Manager list for each
// subscription. The Reader role is enough.
func resourceManager(id string, produces []record.Type, rels ...record.Rel) sdk.UnitKind {
	return sdk.UnitKind{
		ID: id, SubScope: subScopeSubscription, Fanout: true, DiscoveredBy: UnitSubscriptions,
		Produces: produces, Relationships: rels, Permissions: []string{"Reader"},
	}
}

// discoveryUnit is the unit that lists the subscriptions.
var discoveryUnit = sdk.UnitKind{ID: UnitSubscriptions, SubScope: subScopeTenant}.Instance()

// instanceOf names a fan-out kind's unit for one subscription or vault.
func instanceOf(unitID, id string) record.Unit {
	return sdk.UnitKind{ID: unitID, Fanout: true}.InstanceOf(id)
}

// vaultUnit identifies a vault's unit by the vault's name, which is unique
// across Azure.
func vaultUnit(unitID string, v vault) record.Unit {
	return instanceOf(unitID, v.Name)
}

func perVault(unitID string) bool {
	return unitID == UnitSecrets || unitID == UnitKeys || unitID == UnitCertificates
}

type settings struct {
	tenant string
	// allowed limits the scan to these subscriptions. Empty means all.
	allowed map[string]bool
}

func parseSettings(config map[string]string) (settings, error) {
	tenant := config[configTenantID]
	if !guidPattern.MatchString(tenant) {
		return settings{}, fmt.Errorf("tenant_id must be the tenant ID, a GUID such as " +
			"00000000-0000-0000-0000-000000000000, not a domain name. The Microsoft Entra admin " +
			"center shows it under Overview as Tenant ID")
	}
	s := settings{tenant: strings.ToLower(tenant), allowed: map[string]bool{}}
	for _, id := range strings.Split(config[configSubscriptions], ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !guidPattern.MatchString(id) {
			return settings{}, fmt.Errorf("subscriptions: %q is not a subscription ID", id)
		}
		s.allowed[strings.ToLower(id)] = true
	}
	return s, nil
}

func (c *Connector) newScan(ctx context.Context, req sdk.Request, emit sdk.Emitter) (*scan, error) {
	config, err := parseSettings(req.Config)
	if err != nil {
		return nil, err
	}
	return &scan{
		Run: fetch.Run{Ctx: ctx, Emit: emit}, settings: config, armBase: c.armBase,
		client: &fetch.Client{HTTP: req.HTTP, Sleep: c.sleep}, vaultSuffix: c.vaultSuffix,
		probeLimit:         c.probeLimit,
		inheritedRequested: slices.Contains(req.Scope, inheritedUnit),
		contentsRequested: slices.ContainsFunc(req.Scope, func(unit record.Unit) bool {
			return perVault(unit.Kind())
		}),
		vaultReads: map[string]vaultRead{},
	}, nil
}

// Discover implements sdk.Connector. It lists the subscriptions, then scans
// each one's units in turn.
func (c *Connector) Discover(ctx context.Context, req sdk.Request, emit sdk.Emitter) error {
	s, err := c.newScan(ctx, req, emit)
	if err != nil {
		return err
	}
	discovered := slices.Contains(req.Scope, discoveryUnit)
	subscriptions, listErr, err := s.discoverSubscriptions(discovered)
	if err != nil {
		return err
	}
	for _, sub := range subscriptions {
		if !discovered {
			break
		}
		if err := s.scanSubscription(sub.ID); err != nil {
			return err
		}
	}
	if !s.inheritedRequested {
		return nil
	}
	return s.Unit(inheritedUnit, func() error {
		return s.inheritedUnitOf(subscriptions, listErr, discovered)
	})
}

// inheritedUnitOf records the inherited role assignments of the listed
// subscriptions. It fails if they could not be listed. If discovery did not
// run, it warns about allowed subscriptions that Azure did not list.
func (s *scan) inheritedUnitOf(
	subscriptions []subscription, listErr error, discovered bool,
) error {
	if listErr != nil {
		return listErr
	}
	if !discovered {
		if err := s.warnUnlisted(subscriptions, inheritedUnit); err != nil {
			return err
		}
	}
	return s.inheritedRoleAssignments(subscriptions)
}

// discoverSubscriptions lists the subscriptions. discovered is true if the scan
// asked for the discovery unit. Without it, the list is only needed for
// inherited_role_assignments. listErr is why the list could not be read, and
// err ends the scan.
func (s *scan) discoverSubscriptions(
	discovered bool,
) (subscriptions []subscription, listErr, err error) {
	if !discovered {
		if !s.inheritedRequested {
			return nil, nil, nil
		}
		subscriptions, listErr = s.subscriptions()
		return subscriptions, listErr, nil
	}
	err = s.Unit(discoveryUnit, func() error {
		if subscriptions, listErr = s.subscriptions(); listErr != nil {
			return listErr
		}
		s.Progress()
		if err := s.warnUnlisted(subscriptions, discoveryUnit); err != nil {
			return err
		}
		return s.listAllVaults(subscriptions)
	})
	if err == nil && listErr == nil {
		err = s.announce(subscriptions)
	}
	return subscriptions, listErr, err
}

// warnUnlisted warns about each allowed subscription that Azure did not list,
// so that it is not skipped silently. Ilune may have no role on it, or it may be
// disabled or in another tenant.
func (s *scan) warnUnlisted(listed []subscription, unit record.Unit) error {
	found := map[string]bool{}
	for _, sub := range listed {
		found[sub.ID] = true
	}
	var missing []string
	for id := range s.allowed {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	slices.Sort(missing)
	for _, id := range missing {
		err := s.Warn(record.Warning{
			Code: "subscription_not_listed", Unit: unit, Count: 1,
			Message: fmt.Sprintf("subscription %s is in the allow-list, but Azure did not list it "+
				"for this identity: it has no role on it, or it is disabled or in another tenant", id),
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// listAllVaults lists the vaults of every subscription before any is scanned,
// if the scan needs them. If one list fails, discovery ends with that error. A
// vault that is missing from the run is then not taken to be deleted.
func (s *scan) listAllVaults(subscriptions []subscription) error {
	if !s.contentsRequested {
		return nil
	}
	var first error
	for _, sub := range subscriptions {
		_, err := s.vaultsOf(sub.ID)
		if err == nil {
			continue
		}
		if s.Fatal(err) {
			return err
		}
		first = cmp.Or(first, err)
		if err := s.Warn(record.Warning{
			Code: "vaults_unlisted", Unit: discoveryUnit, Count: 1,
			Message: fmt.Sprintf("could not list the key vaults of subscription %s, so their "+
				"secrets, keys and certificates are not scanned: %v", sub.ID, err),
		}); err != nil {
			return err
		}
	}
	return first
}

// announce names every requested unit of the listed subscriptions and their
// vaults before any is scanned. If the scan stops early, the units it did not
// reach are then reported as failed, not left out.
func (s *scan) announce(subscriptions []subscription) error {
	for _, sub := range subscriptions {
		vaults := s.vaultReads[sub.ID].vaults
		for _, step := range unitPlan {
			ids := []string{sub.ID}
			if step.contents != nil {
				ids = vaultNames(vaults)
			}
			for _, id := range ids {
				_, err := s.Emit.Instance(step.id, id)
				if err != nil && !errors.Is(err, sdk.ErrNotRequested) {
					return err
				}
			}
		}
	}
	return nil
}

func vaultNames(vaults []vault) []string {
	names := make([]string, 0, len(vaults))
	for _, v := range vaults {
		names = append(names, v.Name)
	}
	return names
}

// scanSubscription enumerates the requested units of one subscription and of
// its vaults.
func (s *scan) scanSubscription(id string) error {
	s.use(id)
	for _, step := range unitPlan {
		// Try a failed role assignment read again once for each kind of unit,
		// not for each vault. A refused or throttled list would otherwise be
		// retried for every vault.
		s.retryFailedAssignments()
		if step.contents != nil {
			if err := s.scanVaults(step.id, *step.contents); err != nil {
				return err
			}
			continue
		}
		if err := s.scanUnit(step.id, id, step.enumerate); err != nil {
			return err
		}
	}
	return nil
}

// scanVaults scans one kind of unit in each listed vault of the subscription.
// If the vaults could not be listed, nothing is scanned here and the vaults
// unit fails.
func (s *scan) scanVaults(unitID string, c collection) error {
	for _, v := range s.vaultReads[s.subscription].vaults {
		err := s.scanUnit(unitID, v.Name, func(s *scan) error { return s.vaultContents(v, c) })
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) scanUnit(unitID, id string, enumerate func(*scan) error) error {
	unit, err := s.Emit.Instance(unitID, id)
	if errors.Is(err, sdk.ErrNotRequested) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.Unit(unit, func() error { return enumerate(s) })
}
