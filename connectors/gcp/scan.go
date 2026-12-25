package gcp

import (
	"net/url"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// privilegedRoles can read secret values or control the secret.
var privilegedRoles = map[string]bool{
	"roles/secretmanager.secretAccessor": true, "roles/secretmanager.admin": true,
	"roles/owner": true, "roles/editor": true,
}

// scan is the state of one Discover or Check call. Check leaves Run's emitter
// unset and emits nothing.
type scan struct {
	fetch.Run
	base    string
	project string
	client  *fetch.Client
}

// secret holds what Ilune reads about a secret, which never includes its value.
// Ilune does not read labels or annotations, which are free text.
type secret struct {
	Name        string     `json:"name"`
	CreateTime  *time.Time `json:"createTime"`
	ExpireTime  *time.Time `json:"expireTime"`
	Replication struct {
		Automatic   *struct{} `json:"automatic"`
		UserManaged *struct{} `json:"userManaged"`
	} `json:"replication"`
	Rotation struct {
		NextRotationTime *time.Time `json:"nextRotationTime"`
	} `json:"rotation"`
}

type secretPage struct {
	Secrets       []secret `json:"secrets"`
	NextPageToken string   `json:"nextPageToken"`
}

type iamPolicy struct {
	Bindings []struct {
		Role      string    `json:"role"`
		Members   []string  `json:"members"`
		Condition *struct{} `json:"condition"`
	} `json:"bindings"`
}

func (s *scan) secretsURL() string {
	return s.base + "/projects/" + url.PathEscape(s.project) + "/secrets"
}

// eachSecret lists every secret. If Google repeats a page token, it returns an
// error instead of reading the same pages again.
func (s *scan) eachSecret(each func(secret) error) error {
	token := ""
	guard := fetch.NewPages("secret manager "+strings.TrimPrefix(s.secretsURL(), s.base), "")
	for {
		query := url.Values{"pageSize": {"1000"}}
		if token != "" {
			query.Set("pageToken", token)
		}
		var page secretPage
		if _, err := s.client.Get(s.Ctx, s.secretsURL()+"?"+query.Encode(), &page); err != nil {
			return err
		}
		for _, item := range page.Secrets {
			if err := each(item); err != nil {
				return err
			}
		}
		if err := guard.Next(page.NextPageToken); err != nil {
			return err
		}
		if page.NextPageToken == "" {
			return nil
		}
		token = page.NextPageToken
	}
}

func (s *scan) secretKey(item secret) string {
	return "gcp-secret:" + item.Name
}

func (s *scan) secretStore() record.Ref {
	return record.Ref{
		Key: "gcp-secretmanager:" + s.project, RefKind: record.RefResource,
		DisplayName: "Secret Manager " + s.project,
	}
}

func (s *scan) secrets() error {
	return s.eachSecret(func(item secret) error {
		entry := record.SecretEntry{
			Key: s.secretKey(item), Unit: instance(UnitSecrets), Kind: kindSecret,
			Class: record.ClassSecret,
			Store: s.secretStore(), DisplayName: secretID(item.Name),
			CreatedAt: utc(item.CreateTime), Expiry: record.ExpiryNone,
			State: record.CredentialActive, Attributes: map[string]any{"project": s.project},
		}
		if item.ExpireTime != nil {
			entry.Expiry = item.ExpireTime.UTC().Format(time.RFC3339)
		}
		if next := item.Rotation.NextRotationTime; next != nil {
			entry.Attributes["next_rotation"] = next.UTC().Format(time.RFC3339)
		}
		switch {
		case item.Replication.Automatic != nil:
			entry.Attributes["replication"] = "automatic"
		case item.Replication.UserManaged != nil:
			entry.Attributes["replication"] = "user_managed"
		}
		return s.Track(s.Emit.SecretEntry(entry))
	})
}

// accessPolicies records which roles each secret's IAM policy gives to service
// accounts. People and groups are left out. If one policy cannot be read, the
// others are still read.
func (s *scan) accessPolicies() error {
	var first error
	err := s.eachSecret(func(item secret) error {
		var policy iamPolicy
		_, err := s.client.Get(s.Ctx, s.base+"/"+item.Name+":getIamPolicy", &policy)
		if s.Fatal(err) {
			return err
		}
		if err != nil {
			if first == nil {
				first = err
			}
			return nil
		}
		s.Progress()
		return s.policyGrants(item, policy)
	})
	if err != nil {
		return err
	}
	return first
}

func (s *scan) policyGrants(item secret, policy iamPolicy) error {
	for _, binding := range policy.Bindings {
		for _, member := range binding.Members {
			email, ok := strings.CutPrefix(member, "serviceAccount:")
			if !ok {
				continue
			}
			err := s.Track(s.Emit.Relationship(record.Relationship{
				Key:  "gcp-secret-grant:" + item.Name + "/" + binding.Role + "/" + email,
				Unit: instance(UnitSecretAccessPolicies), Rel: record.RelHasPermission,
				From: record.Ref{Key: "gcp-sa:" + email, RefKind: record.RefIdentity, DisplayName: email},
				To: record.Ref{
					Key: s.secretKey(item), RefKind: record.RefResource, DisplayName: secretID(item.Name),
				},
				Attributes: map[string]any{
					"grant": record.Ref{
						Key: "gcp-role:" + binding.Role, RefKind: record.RefDefinition,
						DisplayName: binding.Role,
					},
					"grant_kind": "role", "privileged": privilegedRoles[binding.Role],
					"conditional": binding.Condition != nil,
				},
			}))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// secretID returns <id> from projects/<number>/secrets/<id>.
func secretID(name string) string {
	return name[strings.LastIndex(name, "/")+1:]
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
