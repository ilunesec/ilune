package gitlab

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const (
	// machineUsersPath lists service accounts and bots. It leaves out people
	// and GitLab's own internal bots.
	machineUsersPath = "/api/v4/users?exclude_humans=true&exclude_internal=true"
	// For an administrator, tokensPath lists every personal access token,
	// including project and group access tokens.
	tokensPath = "/api/v4/personal_access_tokens"
)

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	base   string
	host   string
	client *fetch.Client
	now    func() time.Time

	machines       map[int]bool
	machinesLoaded bool
}

func withPageSize(path, size string) string {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + "per_page=" + size
}

// pages reads every page of a list by following the Link header. A next link
// must stay on the instance, so that the token goes nowhere else. If a next
// link repeats, pages returns an error instead of reading the same pages again.
func pages[T any](s *scan, path string, each func([]T) error) error {
	next := s.base + withPageSize(path, pageSize)
	guard := fetch.NewPages("gitlab "+path, next)
	for next != "" {
		var items []T
		header, err := s.client.Get(s.Ctx, next, &items)
		if err != nil {
			return err
		}
		if err := each(items); err != nil {
			return err
		}
		next = fetch.NextLink(header)
		if next != "" && !strings.HasPrefix(next, s.base+"/") {
			return fmt.Errorf("gitlab returned a next page link outside %s", s.base)
		}
		if err := guard.Next(next); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) userKey(id int) string {
	return "gitlab-user:" + s.host + "/" + strconv.Itoa(id)
}

func (s *scan) resource(kind string, id int, name string) record.Ref {
	return record.Ref{
		Key:     "gitlab-" + kind + ":" + s.host + "/" + strconv.Itoa(id),
		RefKind: record.RefResource, DisplayName: name,
	}
}

func (s *scan) instanceRef() record.Ref {
	return record.Ref{
		Key: "gitlab-instance:" + s.host, RefKind: record.RefResource, DisplayName: s.host,
	}
}

type machineUser struct {
	ID        int        `json:"id"`
	Username  string     `json:"username"`
	State     string     `json:"state"`
	CreatedAt *time.Time `json:"created_at"`
}

// loadMachines lists the machine users, which the token units use to tell
// machine tokens from personal ones. Only a complete list is kept, so the next
// unit tries again after a failure.
func (s *scan) loadMachines(each func(machineUser) error) error {
	if s.machinesLoaded && each == nil {
		return nil
	}
	s.machines = map[int]bool{}
	err := pages(s, machineUsersPath, func(users []machineUser) error {
		for _, user := range users {
			s.machines[user.ID] = true
			if each != nil {
				if err := each(user); err != nil {
					return err
				}
			}
		}
		return nil
	})
	s.machinesLoaded = err == nil
	return err
}

func (s *scan) machineUsers() error {
	return s.loadMachines(func(user machineUser) error {
		state := record.SourceStateEnabled
		if user.State != "active" {
			state = record.SourceStateDisabled
		}
		return s.Track(s.Emit.Identity(record.Identity{
			Key:         s.userKey(user.ID),
			Unit:        instance(UnitMachineUsers),
			Kind:        kindMachineUser,
			Category:    record.CategoryWorkload,
			DisplayName: user.Username,
			SourceState: state,
			Origin:      record.OriginInternal,
			CreatedAt:   utc(user.CreatedAt),
			Attributes:  map[string]any{"username": user.Username},
		}))
	})
}

// accessToken holds what Ilune reads about an access token. GitLab never returns
// the token itself, and Ilune does not read the IP addresses that used it.
type accessToken struct {
	ID         int        `json:"id"`
	Name       string     `json:"name"`
	Revoked    bool       `json:"revoked"`
	Active     bool       `json:"active"`
	CreatedAt  *time.Time `json:"created_at"`
	ExpiresAt  string     `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Scopes     []string   `json:"scopes"`
	UserID     int        `json:"user_id"`
}

func (s *scan) tokenKey(id int) string {
	return "gitlab-token:" + s.host + "/" + strconv.Itoa(id)
}

// accessTokens records every token, with the machine user or person who holds
// it.
func (s *scan) accessTokens() error {
	if err := s.loadMachines(nil); err != nil {
		return err
	}
	return pages(s, tokensPath, func(tokens []accessToken) error {
		for _, token := range tokens {
			holder := record.Ref{Key: s.userKey(token.UserID), RefKind: record.RefHuman}
			if s.machines[token.UserID] {
				holder.RefKind = record.RefIdentity
			}
			err := s.Track(s.Emit.Credential(record.Credential{
				Key:         s.tokenKey(token.ID),
				Unit:        instance(UnitAccessTokens),
				Kind:        record.CredentialToken,
				Holder:      holder,
				CreatedAt:   utc(token.CreatedAt),
				Expiry:      expiry(token.ExpiresAt),
				State:       activeState(token.Active && !token.Revoked),
				Identifiers: map[string]string{"token_id": strconv.Itoa(token.ID)},
				Attributes:  map[string]any{"name": token.Name, "scopes": token.Scopes},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// tokenUsage records each token's last use. GitLab keeps it for as long as the
// token exists, so a token without one was never used.
func (s *scan) tokenUsage() error {
	return pages(s, tokensPath, func(tokens []accessToken) error {
		for _, token := range tokens {
			err := s.Track(s.Emit.Usage(record.Usage{
				Key:        s.tokenKey(token.ID),
				Unit:       instance(UnitTokenUsage),
				LastUsedAt: utc(token.LastUsedAt),
				Basis:      "token_authentication",
				Window:     "token_lifetime",
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

type projectLink struct {
	ID   int    `json:"id"`
	Path string `json:"path_with_namespace"`
}

// deployKey holds what Ilune reads about a deploy key. Ilune identifies the key
// by its fingerprint and does not read the public key.
type deployKey struct {
	ID          int           `json:"id"`
	Title       string        `json:"title"`
	CreatedAt   *time.Time    `json:"created_at"`
	ExpiresAt   string        `json:"expires_at"`
	Fingerprint string        `json:"fingerprint_sha256"`
	Write       []projectLink `json:"projects_with_write_access"`
	ReadOnly    []projectLink `json:"projects_with_readonly_access"`
}

// deployKeys records a deploy key once for each project that uses it. Some
// GitLab versions do not report read-only use. They list only the projects that
// the key can write to.
func (s *scan) deployKeys() error {
	return pages(s, "/api/v4/deploy_keys", func(keys []deployKey) error {
		for _, key := range keys {
			for _, use := range []struct {
				access   string
				projects []projectLink
			}{{"write", key.Write}, {"read", key.ReadOnly}} {
				for _, project := range use.projects {
					credential := s.deployKeyCredential(key, project, use.access)
					if err := s.Track(s.Emit.Credential(credential)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func (s *scan) deployKeyCredential(
	key deployKey, project projectLink, access string,
) record.Credential {
	return record.Credential{
		Key: "gitlab-deploy-key:" + s.host + "/" + strconv.Itoa(key.ID) + "/" +
			strconv.Itoa(project.ID),
		Unit:        instance(UnitDeployKeys),
		Kind:        record.CredentialKey,
		Holder:      s.resource("project", project.ID, project.Path),
		CreatedAt:   utc(key.CreatedAt),
		Expiry:      expiry(key.ExpiresAt),
		State:       activeState(!s.expired(key.ExpiresAt)),
		Identifiers: map[string]string{"fingerprint_sha256": key.Fingerprint},
		Attributes:  map[string]any{"name": key.Title, "access": access},
	}
}

type deployToken struct {
	ID        int      `json:"id"`
	Name      string   `json:"name"`
	ExpiresAt string   `json:"expires_at"`
	Revoked   bool     `json:"revoked"`
	Expired   bool     `json:"expired"`
	Scopes    []string `json:"scopes"`
}

// deployTokens records all deploy tokens. The list does not say which project
// or group a token belongs to, so the instance holds them.
func (s *scan) deployTokens() error {
	return pages(s, "/api/v4/deploy_tokens", func(tokens []deployToken) error {
		for _, token := range tokens {
			err := s.Track(s.Emit.Credential(record.Credential{
				Key:         "gitlab-deploy-token:" + s.host + "/" + strconv.Itoa(token.ID),
				Unit:        instance(UnitDeployTokens),
				Kind:        record.CredentialToken,
				Holder:      s.instanceRef(),
				Expiry:      expiry(token.ExpiresAt),
				State:       activeState(!token.Revoked && !token.Expired),
				Identifiers: map[string]string{"token_id": strconv.Itoa(token.ID)},
				Attributes:  map[string]any{"name": token.Name, "scopes": token.Scopes},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// variable holds what Ilune reads about a CI/CD variable. GitLab returns the
// value too, but there is no field for it, so it is never decoded.
type variable struct {
	Key              string `json:"key"`
	VariableType     string `json:"variable_type"`
	EnvironmentScope string `json:"environment_scope"`
	Protected        bool   `json:"protected"`
	Masked           bool   `json:"masked"`
	Hidden           bool   `json:"hidden"`
}

type namedObject struct {
	ID   int    `json:"id"`
	Path string `json:"full_path"`
	// PathWithNamespace is a project's full path. Groups use Path.
	PathWithNamespace string `json:"path_with_namespace"`
}

// firstError keeps the first error, so that a unit can carry on and report it
// at the end.
type firstError struct{ err error }

func (f *firstError) keep(err error) {
	if f.err == nil {
		f.err = err
	}
}

// variables records the CI/CD variables of the instance, groups and projects.
// If one group or project fails, the others are still read.
func (s *scan) variables() error {
	var first firstError
	err := s.variablesOf("/api/v4/admin/ci/variables", "instance", s.instanceRef())
	if s.Fatal(err) {
		return err
	}
	first.keep(err)
	for _, scope := range []struct{ kind, path string }{
		{"group", "/api/v4/groups?all_available=true"},
		{"project", "/api/v4/projects?simple=true&order_by=id&sort=asc"},
	} {
		err := pages(s, scope.path, s.ownerVariables(scope.kind, &first))
		if s.Fatal(err) {
			return err
		}
		first.keep(err)
	}
	return first.err
}

func (s *scan) ownerVariables(kind string, first *firstError) func([]namedObject) error {
	return func(objects []namedObject) error {
		for _, object := range objects {
			id := strconv.Itoa(object.ID)
			err := s.variablesOf("/api/v4/"+kind+"s/"+id+"/variables", kind+"/"+id,
				s.resource(kind, object.ID, object.Path+object.PathWithNamespace))
			if s.Fatal(err) {
				return err
			}
			first.keep(err)
		}
		return nil
	}
}

func (s *scan) variablesOf(path, owner string, store record.Ref) error {
	err := pages(s, path, func(items []variable) error {
		for _, v := range items {
			key := "gitlab-variable:" + s.host + "/" + owner + "/" + url.PathEscape(v.Key)
			if v.EnvironmentScope != "" {
				key += "/" + url.PathEscape(v.EnvironmentScope)
			}
			err := s.Track(s.Emit.SecretEntry(record.SecretEntry{
				Key:         key,
				Unit:        instance(UnitCIVariables),
				Kind:        kindVariable,
				Class:       record.ClassSecret,
				Store:       store,
				DisplayName: v.Key,
				Expiry:      record.ExpiryNone,
				State:       record.CredentialActive,
				Attributes: map[string]any{
					"variable_type": v.VariableType, "environment_scope": v.EnvironmentScope,
					"protected": v.Protected, "masked": v.Masked, "hidden": v.Hidden,
				},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.Progress()
	}
	return err
}

// expiry turns GitLab's expiry, a date such as 2027-01-01 or a timestamp, into
// the form Ilune records. No value means that it never expires.
func expiry(value string) string {
	if value == "" {
		return record.ExpiryNone
	}
	if date, err := time.Parse(time.DateOnly, value); err == nil {
		return date.UTC().Format(time.RFC3339)
	}
	if moment, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return moment.UTC().Format(time.RFC3339)
	}
	return record.ExpiryUnknown
}

// expired reports whether the expiry date has passed. A missing or unreadable
// date has not.
func (s *scan) expired(value string) bool {
	at, err := time.Parse(time.RFC3339, expiry(value))
	return err == nil && !at.After(s.now())
}

func activeState(active bool) record.CredentialState {
	if active {
		return record.CredentialActive
	}
	return record.CredentialInactive
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
