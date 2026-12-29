package azure

import (
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

// storageAccount holds what Ilune reads about a storage account. The list gives
// when each shared key was created, but not the keys. Ilune never calls
// listKeys, which returns them.
type storageAccount struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		CreationTime    *time.Time `json:"creationTime"`
		KeyCreationTime struct {
			Key1 *time.Time `json:"key1"`
			Key2 *time.Time `json:"key2"`
		} `json:"keyCreationTime"`
		// null means that shared keys are allowed.
		AllowSharedKeyAccess *bool `json:"allowSharedKeyAccess"`
		SASPolicy            *struct {
			SASExpirationPeriod string `json:"sasExpirationPeriod"`
		} `json:"sasPolicy"`
	} `json:"properties"`
}

// storageAccounts records every storage account. It records its two shared keys
// only if the account allows them.
func (s *scan) storageAccounts() error {
	return armList(s, s.subscriptionPath()+"/providers/Microsoft.Storage/storageAccounts"+
		"?api-version="+storageAPIVersion,
		func(account storageAccount) error {
			if err := s.Track(s.Emit.Identity(s.storageIdentity(account))); err != nil {
				return err
			}
			if !account.sharedKeysAllowed() {
				return nil
			}
			created := account.Properties.KeyCreationTime
			for _, key := range []struct {
				name    string
				created *time.Time
			}{{"key1", created.Key1}, {"key2", created.Key2}} {
				credential := s.storageKey(account, key.name, key.created)
				if err := s.Track(s.Emit.Credential(credential)); err != nil {
					return err
				}
			}
			return nil
		})
}

func (a storageAccount) sharedKeysAllowed() bool {
	return a.Properties.AllowSharedKeyAccess == nil || *a.Properties.AllowSharedKeyAccess
}

// storageIdentity records the account as an identity, because software signs in
// as it with its shared keys. It records whether shared keys are allowed, and
// the policy that limits how long SAS tokens last. Azure does not say whether
// an account is enabled.
func (s *scan) storageIdentity(account storageAccount) record.Identity {
	attributes := map[string]any{"allow_shared_key_access": account.sharedKeysAllowed()}
	if policy := account.Properties.SASPolicy; policy != nil && policy.SASExpirationPeriod != "" {
		attributes["sas_expiration_period"] = policy.SASExpirationPeriod
	}
	return record.Identity{
		Key:  storageAccountKey(account),
		Unit: instanceOf(UnitStorageAccounts, s.subscription),
		Kind: kindStorageAccount, Category: record.CategoryWorkload,
		DisplayName: account.Name, SourceState: record.SourceStateUnknown,
		Origin: record.OriginInternal, CreatedAt: utcSeconds(account.Properties.CreationTime),
		Attributes: attributes,
	}
}

func storageAccountKey(account storageAccount) string {
	return namespaceResource + ":" + strings.ToLower(account.ID)
}

func utcSeconds(at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	utc := at.UTC().Truncate(time.Second)
	return &utc
}

// storageKey records one shared key of an account. A shared key never expires.
func (s *scan) storageKey(
	account storageAccount, name string, created *time.Time,
) record.Credential {
	id := strings.ToLower(account.ID)
	return record.Credential{
		Key:  namespaceStorageKey + ":" + id + "/" + name,
		Unit: instanceOf(UnitStorageAccounts, s.subscription),
		Kind: record.CredentialKey,
		Holder: record.Ref{
			Key: storageAccountKey(account), RefKind: record.RefResource, DisplayName: account.Name,
		},
		CreatedAt:   utcSeconds(created),
		Expiry:      record.ExpiryNone,
		State:       record.CredentialActive,
		Identifiers: map[string]string{"key_name": name},
	}
}

// probeStorageAccounts reads only the first page. The list takes no $top.
func (s *scan) probeStorageAccounts() error {
	var page struct{}
	_, err := s.client.Get(s.Ctx, s.armBase+s.subscriptionPath()+
		"/providers/Microsoft.Storage/storageAccounts?api-version="+storageAPIVersion, &page)
	return err
}
