package github

import (
	"net/url"
	"strconv"
	"time"

	"github.com/ilunesec/ilune/record"
)

// secret is an Actions secret in GitHub's list, which has its name and dates
// but never its value.
type secret struct {
	Name       string     `json:"name"`
	CreatedAt  *time.Time `json:"created_at"`
	UpdatedAt  *time.Time `json:"updated_at"`
	Visibility string     `json:"visibility"`
}

type secretPage struct {
	Secrets []secret `json:"secrets"`
}

func secretsOf(p secretPage) []secret { return p.Secrets }

// actionsSecrets records the Actions secrets of the organization, of each
// repository and of each environment.
func (s *scan) actionsSecrets() error {
	var first firstError
	orgStore := record.Ref{
		Key: "github-org:" + s.host + "/" + s.org, RefKind: record.RefResource, DisplayName: s.org,
	}
	err := s.secrets(s.orgURL("/actions/secrets"), "org/"+s.org, orgStore, "")
	if s.Fatal(err) {
		return err
	}
	if err == nil {
		s.Progress()
	}
	first.keep(err)
	return s.eachRepository(&first, func(repo repository) error {
		id := "repo/" + strconv.FormatInt(repo.ID, 10)
		if err := s.secrets(s.repoURL(repo, "/actions/secrets"), id, s.repoRef(repo), ""); err != nil {
			return err
		}
		return s.environmentSecrets(repo, id)
	})
}

func (s *scan) environmentSecrets(repo repository, owner string) error {
	type page struct {
		Environments []struct {
			Name string `json:"name"`
		} `json:"environments"`
	}
	var names []string
	err := pages(s, s.repoURL(repo, "/environments"),
		func(p page) []string {
			out := make([]string, 0, len(p.Environments))
			for _, environment := range p.Environments {
				out = append(out, environment.Name)
			}
			return out
		},
		func(items []string) error { names = append(names, items...); return nil })
	if err != nil {
		return err
	}
	for _, name := range names {
		path := s.repoURL(repo, "/environments/"+url.PathEscape(name)+"/secrets")
		if err := s.secrets(path, owner+"/env/"+url.PathEscape(name), s.repoRef(repo), name); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) secrets(path, owner string, store record.Ref, environment string) error {
	return pages(s, path, secretsOf, func(items []secret) error {
		for _, item := range items {
			attributes := map[string]any{}
			if item.Visibility != "" {
				attributes["visibility"] = item.Visibility
			}
			if environment != "" {
				attributes["environment"] = environment
			}
			err := s.Track(s.Emit.SecretEntry(record.SecretEntry{
				Key:  "github-secret:" + s.host + "/" + owner + "/" + item.Name,
				Unit: instance(UnitActionsSecrets), Kind: kindSecret, Store: store,
				Class:       record.ClassSecret,
				DisplayName: item.Name, CreatedAt: utc(item.CreatedAt),
				UpdatedAt: utc(item.UpdatedAt), Expiry: record.ExpiryNone,
				State: record.CredentialActive, Attributes: attributes,
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// deployKey is a repository deploy key. Ilune does not read its public key.
type deployKey struct {
	ID        int64      `json:"id"`
	Title     string     `json:"title"`
	CreatedAt *time.Time `json:"created_at"`
	ReadOnly  bool       `json:"read_only"`
}

// deployKeys records each repository's deploy keys, and whether each key can
// write.
func (s *scan) deployKeys() error {
	var first firstError
	return s.eachRepository(&first, func(repo repository) error {
		return pages(s, s.repoURL(repo, "/keys"), array[deployKey], func(items []deployKey) error {
			for _, key := range items {
				id := strconv.FormatInt(key.ID, 10)
				err := s.Track(s.Emit.Credential(record.Credential{
					Key:  "github-deploy-key:" + s.host + "/" + strconv.FormatInt(repo.ID, 10) + "/" + id,
					Unit: instance(UnitDeployKeys), Kind: record.CredentialKey,
					Holder: s.repoRef(repo), CreatedAt: utc(key.CreatedAt),
					Expiry: record.ExpiryNone, State: record.CredentialActive,
					Identifiers: map[string]string{"key_id": id},
					Attributes:  map[string]any{"name": key.Title, "read_only": key.ReadOnly},
				}))
				if err != nil {
					return err
				}
			}
			return nil
		})
	})
}
