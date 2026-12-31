package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// subscription is the part of a Resource Manager subscription that Ilune uses.
type subscription struct {
	ID       string `json:"subscriptionId"`
	TenantID string `json:"tenantId"`
	State    string `json:"state"`
}

// subscriptions returns the tenant's allowed subscriptions that are not
// disabled, sorted by ID. Azure only lists those that Ilune has a role on.
func (s *scan) subscriptions() ([]subscription, error) {
	var found []subscription
	err := armList(s, "/subscriptions?api-version="+subscriptionAPIVersion,
		func(sub subscription) error {
			if s.wanted(sub) {
				sub.ID = strings.ToLower(sub.ID)
				found = append(found, sub)
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(found, func(a, b subscription) int { return strings.Compare(a.ID, b.ID) })
	return found, nil
}

func (s *scan) wanted(sub subscription) bool {
	id := strings.ToLower(sub.ID)
	switch {
	case strings.ToLower(sub.TenantID) != s.tenant, strings.EqualFold(sub.State, "Disabled"):
		return false
	case len(s.allowed) > 0:
		return s.allowed[id]
	default:
		return guidPattern.MatchString(id)
	}
}

// vault is the part of a Resource Manager vault that Ilune uses.
type vault struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		TenantID       string         `json:"tenantId"`
		VaultURI       string         `json:"vaultUri"`
		RBAC           bool           `json:"enableRbacAuthorization"`
		AccessPolicies []accessPolicy `json:"accessPolicies"`
	} `json:"properties"`
	// inheritedScopes are the scopes above the subscription whose role
	// assignments reach the vault.
	inheritedScopes []string
	// inheritedUnread is true if not all role assignments could be read, so
	// inheritedScopes may be incomplete.
	inheritedUnread bool
	// unjudgedScopes are the scopes where a role that Ilune could not judge is
	// assigned. It is only set for an Azure RBAC vault.
	unjudgedScopes map[string]bool
}

type accessPolicy struct {
	TenantID      string `json:"tenantId"`
	ObjectID      string `json:"objectId"`
	ApplicationID string `json:"applicationId"`
	Permissions   struct {
		Keys         []string `json:"keys"`
		Secrets      []string `json:"secrets"`
		Certificates []string `json:"certificates"`
	} `json:"permissions"`
}

// store is what the entries and grants of the vault point to: its Resource
// Manager ID, which is unique.
func (v vault) store() record.Ref {
	return record.Ref{
		Key: namespaceResource + ":" + strings.ToLower(v.ID), RefKind: record.RefResource,
		DisplayName: v.Name,
	}
}

// vaultHost returns the host of the vault's data plane. It checks that it is a
// vault host, so that a changed vaultUri cannot send the credential somewhere
// else.
func (s *scan) vaultHost(v vault) (string, error) {
	parsed, err := url.Parse(v.Properties.VaultURI)
	if err != nil || parsed.Scheme != "https" || !s.isVaultName(parsed.Hostname()) {
		return "", fmt.Errorf("vault %q has no https vaultUri under %s", v.Name, s.vaultSuffix)
	}
	return parsed.Host, nil
}

// isVaultName reports whether a host name ends in the vault suffix and names a
// vault before it, not an empty label.
func (s *scan) isVaultName(host string) bool {
	host = strings.ToLower(host)
	return strings.HasSuffix(host, s.vaultSuffix) && !strings.HasPrefix(host, ".")
}

type vaultRead struct {
	vaults []vault
	err    error
}

func (s *scan) vaults() ([]vault, error) {
	return s.vaultsOf(s.subscription)
}

// vaultsOf returns a subscription's vaults, sorted by ID. It reads them only
// once in a scan.
func (s *scan) vaultsOf(subscription string) ([]vault, error) {
	if read, ok := s.vaultReads[subscription]; ok {
		return read.vaults, read.err
	}
	list, err := s.readVaults(subscription)
	s.vaultReads[subscription] = vaultRead{vaults: list, err: err}
	return list, err
}

// readVaults reads a subscription's vault list, sorted by ID.
func (s *scan) readVaults(subscription string) ([]vault, error) {
	var list []vault
	err := armList(s, "/subscriptions/"+subscription+
		"/providers/Microsoft.KeyVault/vaults?api-version="+armAPIVersion,
		func(v vault) error {
			list = append(list, v)
			return nil
		})
	if err != nil {
		list = nil
	}
	slices.SortFunc(list, func(a, b vault) int { return strings.Compare(a.ID, b.ID) })
	return list, err
}

// probe asks a vault for one item, to see whether Ilune has access. It gives up
// after probeLimit, so that a vault that does not answer holds up no other.
func (s *scan) probe(v vault, object string) error {
	host, err := s.vaultHost(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.Ctx, s.probeLimit)
	defer cancel()
	// status and code are those of the last answer that was not successful.
	var status int
	var code string
	client := *s.client
	client.Classify = func(got int, body []byte) int {
		status, code = got, innerCode(body)
		return got
	}
	var page struct{}
	_, err = client.Get(ctx,
		"https://"+host+"/"+object+"?api-version="+vaultAPIVersion+"&maxresults=1", &page)
	switch {
	case err == nil:
		return nil
	case status == http.StatusForbidden:
		return &refusedError{err: err, code: code}
	case status != 0 && errors.Is(err, context.DeadlineExceeded):
		// The limit passed while waiting to try again, so the answer stands.
		return &fetch.StatusError{Status: status, Path: host + "/" + object}
	}
	return err
}
