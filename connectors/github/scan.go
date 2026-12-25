package github

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	base   string
	host   string
	org    string
	client *fetch.Client

	repoList     []repository
	repoLoaded   bool
	grantList    []grant
	grantsLoaded bool
}

func (s *scan) orgURL(suffix string) string {
	return s.base + "/orgs/" + url.PathEscape(s.org) + suffix
}

// pages reads every page of a list. items gets the list out of a page, because
// some pages wrap it in an object. A next link must stay on the API, so that
// the token goes nowhere else. If a next link repeats, pages returns an error
// instead of reading the same pages again.
func pages[B, T any](s *scan, first string, items func(B) []T, each func([]T) error) error {
	next := first + "?per_page=" + pageSize
	guard := fetch.NewPages("github "+strings.TrimPrefix(first, s.base), next)
	for next != "" {
		var body B
		header, err := s.client.Get(s.Ctx, next, &body)
		if err != nil {
			return err
		}
		if err := each(items(body)); err != nil {
			return err
		}
		next = fetch.NextLink(header)
		if next != "" && !strings.HasPrefix(next, s.base+"/") {
			return fmt.Errorf("github returned a next page link outside %s", s.base)
		}
		if err := guard.Next(next); err != nil {
			return err
		}
	}
	return nil
}

func array[T any](body []T) []T { return body }

type installation struct {
	ID                  int64             `json:"id"`
	AppID               int64             `json:"app_id"`
	AppSlug             string            `json:"app_slug"`
	CreatedAt           *time.Time        `json:"created_at"`
	SuspendedAt         *time.Time        `json:"suspended_at"`
	RepositorySelection string            `json:"repository_selection"`
	Permissions         map[string]string `json:"permissions"`
}

// installations records each App installed on the organization as a workload
// identity.
func (s *scan) installations() error {
	type page struct {
		Installations []installation `json:"installations"`
	}
	return pages(s, s.orgURL("/installations"), func(p page) []installation { return p.Installations },
		func(items []installation) error {
			for _, item := range items {
				if err := s.installation(item); err != nil {
					return err
				}
			}
			return nil
		})
}

func (s *scan) installation(item installation) error {
	key := "github-installation:" + s.host + "/" + strconv.FormatInt(item.ID, 10)
	state := record.SourceStateEnabled
	if item.SuspendedAt != nil {
		state = record.SourceStateDisabled
	}
	err := s.Track(s.Emit.Identity(record.Identity{
		Key: key, Unit: instance(UnitAppInstallations), Kind: kindInstallation,
		Category: record.CategoryWorkload, DisplayName: item.AppSlug, SourceState: state,
		Origin: record.OriginUnknown, CreatedAt: utc(item.CreatedAt),
		Attributes: map[string]any{
			"app_slug": item.AppSlug, "permissions": flatten(item.Permissions),
			"repository_selection": item.RepositorySelection,
		},
	}))
	if err != nil {
		return err
	}
	return s.Track(s.Emit.Relationship(record.Relationship{
		Key:  "github-instance:" + s.host + "/" + strconv.FormatInt(item.ID, 10),
		Unit: instance(UnitAppInstallations), Rel: record.RelInstanceOf,
		From: record.Ref{Key: key},
		To: record.Ref{
			Key:     "github-app:" + s.host + "/" + strconv.FormatInt(item.AppID, 10),
			RefKind: record.RefIdentity, DisplayName: item.AppSlug,
		},
	}))
}

// flatten turns a permission map such as {"contents": "read"} into sorted
// "contents:read" strings.
func flatten(permissions map[string]string) []string {
	out := make([]string, 0, len(permissions))
	for name, level := range permissions {
		out = append(out, name+":"+level)
	}
	slices.Sort(out)
	return out
}

// grant is one fine-grained personal access token approved for the
// organization. Ilune does not read the owner's email.
type grant struct {
	TokenID   int64  `json:"token_id"`
	TokenName string `json:"token_name"`
	Owner     struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	} `json:"owner"`
	RepositorySelection string     `json:"repository_selection"`
	Expired             bool       `json:"token_expired"`
	ExpiresAt           *time.Time `json:"token_expires_at"`
	LastUsedAt          *time.Time `json:"token_last_used_at"`
	AccessGrantedAt     *time.Time `json:"access_granted_at"`
	Permissions         struct {
		Organization map[string]string `json:"organization"`
		Repository   map[string]string `json:"repository"`
		Other        map[string]string `json:"other"`
	} `json:"permissions"`
}

func (s *scan) tokenKey(id int64) string {
	return "github-token:" + s.host + "/" + strconv.FormatInt(id, 10)
}

// fineGrainedTokens records each approved token as a credential of the person
// who owns it, with its permissions.
func (s *scan) fineGrainedTokens() error {
	return s.eachGrant(func(g grant) error {
		permissions := prefixed("organization", g.Permissions.Organization)
		permissions = append(permissions, prefixed("repository", g.Permissions.Repository)...)
		permissions = append(permissions, prefixed("other", g.Permissions.Other)...)
		return s.Track(s.Emit.Credential(record.Credential{
			Key: s.tokenKey(g.TokenID), Unit: instance(UnitFineGrainedTokens),
			Kind: record.CredentialToken,
			Holder: record.Ref{
				Key:     "github-user:" + s.host + "/" + strconv.FormatInt(g.Owner.ID, 10),
				RefKind: record.RefHuman, DisplayName: g.Owner.Login,
			},
			CreatedAt:   utc(g.AccessGrantedAt),
			Expiry:      expiry(g.ExpiresAt),
			State:       activeState(!g.Expired),
			Identifiers: map[string]string{"token_id": strconv.FormatInt(g.TokenID, 10)},
			Attributes: map[string]any{
				"name": g.TokenName, "repository_selection": g.RepositorySelection,
				"permissions": permissions,
			},
		}))
	})
}

func prefixed(scope string, permissions map[string]string) []string {
	out := flatten(permissions)
	for i, permission := range out {
		out[i] = scope + ":" + permission
	}
	return out
}

func (s *scan) tokenUsage() error {
	return s.eachGrant(func(g grant) error {
		return s.Track(s.Emit.Usage(record.Usage{
			Key: s.tokenKey(g.TokenID), Unit: instance(UnitTokenUsage),
			LastUsedAt: utc(g.LastUsedAt), Basis: "token_authentication",
			Window: "token_lifetime",
		}))
	})
}

// eachGrant calls visit for each approved token. A failure part-way keeps the
// tokens already recorded. Only a complete list is kept for the next unit,
// which otherwise reads it again.
func (s *scan) eachGrant(visit func(grant) error) error {
	if s.grantsLoaded {
		for _, g := range s.grantList {
			if err := visit(g); err != nil {
				return err
			}
		}
		return nil
	}
	var list []grant
	err := pages(s, s.orgURL("/personal-access-tokens"), array[grant], func(items []grant) error {
		list = append(list, items...)
		for _, g := range items {
			if err := visit(g); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.grantList, s.grantsLoaded = list, true
	return nil
}

type repository struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

// repositories lists the repositories once for all units. Only a complete list
// is kept, so a unit tries again after a failure.
func (s *scan) repositories() ([]repository, error) {
	if s.repoLoaded {
		return s.repoList, nil
	}
	var list []repository
	err := pages(s, s.orgURL("/repos"), array[repository], func(items []repository) error {
		list = append(list, items...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.repoList, s.repoLoaded = list, true
	return list, nil
}

func (s *scan) repoURL(repo repository, suffix string) string {
	owner, name, _ := strings.Cut(repo.FullName, "/")
	return s.base + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + suffix
}

func (s *scan) repoRef(repo repository) record.Ref {
	return record.Ref{
		Key:     "github-repo:" + s.host + "/" + strconv.FormatInt(repo.ID, 10),
		RefKind: record.RefResource, DisplayName: repo.FullName,
	}
}

// firstError keeps the first error, so that a unit can carry on and report it
// at the end.
type firstError struct{ err error }

func (f *firstError) keep(err error) {
	if f.err == nil {
		f.err = err
	}
}

// eachRepository calls read for every repository. If one fails, the others are
// still read, and the unit ends with the first error.
func (s *scan) eachRepository(first *firstError, read func(repository) error) error {
	repos, err := s.repositories()
	if err != nil {
		return err
	}
	for _, repo := range repos {
		err := read(repo)
		if s.Fatal(err) {
			return err
		}
		if err == nil {
			s.Progress()
		}
		first.keep(err)
	}
	return first.err
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func expiry(t *time.Time) string {
	if t == nil {
		return record.ExpiryNone
	}
	return t.UTC().Format(time.RFC3339)
}

func activeState(active bool) record.CredentialState {
	if active {
		return record.CredentialActive
	}
	return record.CredentialInactive
}
