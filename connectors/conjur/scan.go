package conjur

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// privilegedActions let a host fetch or change a value. read only shows
// metadata.
var privilegedActions = map[string]bool{"execute": true, "update": true}

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	base     string
	host     string
	account  string
	client   *fetch.Client
	pageSize int
}

// resource holds what Ilune reads about a Conjur resource, which never includes
// a secret value. Ilune does not read annotations, which are free text.
type resource struct {
	ID          string     `json:"id"`
	Policy      string     `json:"policy"`
	CreatedAt   *time.Time `json:"created_at"`
	Permissions []struct {
		Privilege string `json:"privilege"`
		Role      string `json:"role"`
	} `json:"permissions"`
	Secrets []struct {
		Version   int        `json:"version"`
		ExpiresAt *time.Time `json:"expires_at"`
	} `json:"secrets"`
}

func (s *scan) listURL(kind string, offset, limit int) string {
	query := url.Values{
		"kind": {kind}, "limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset)},
	}
	return s.base + "/resources/" + url.PathEscape(s.account) + "?" + query.Encode()
}

// each lists every resource of one kind, page by page, until a page is empty. A
// short page does not mean the end, because Conjur limits the page size and a
// server may use a lower limit. If a resource appears twice, the offset is not
// moving. each then returns an error, so that it does not loop and the unit is
// not complete.
func (s *scan) each(kind string, visit func(resource) error) error {
	seen := map[string]bool{}
	for offset := 0; ; {
		var page []resource
		if _, err := s.client.Get(s.Ctx, s.listURL(kind, offset, s.pageSize), &page); err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, item := range page {
			if seen[item.ID] {
				// Errors never include the resource name.
				return fmt.Errorf("conjur listed the same %s twice; the offset %d is not advancing",
					kind, offset)
			}
			seen[item.ID] = true
			if err := visit(item); err != nil {
				return err
			}
		}
		offset += len(page)
	}
}

// name returns the identifier after "account:kind:".
func name(id string) string {
	parts := strings.SplitN(id, ":", 3)
	return parts[len(parts)-1]
}

func kind(id string) string {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) < 3 {
		return ""
	}
	return parts[1]
}

func (s *scan) key(namespace, id string) string {
	return namespace + ":" + s.host + "/" + id
}

func (s *scan) hosts() error {
	return s.each("host", func(item resource) error {
		return s.Track(s.Emit.Identity(record.Identity{
			Key: s.key("conjur-host", item.ID), Unit: instance(UnitHosts), Kind: kindHost,
			Category: record.CategoryWorkload, DisplayName: name(item.ID),
			SourceState: record.SourceStateEnabled, Origin: record.OriginInternal,
			CreatedAt: utc(item.CreatedAt), Attributes: map[string]any{"policy": name(item.Policy)},
		}))
	})
}

func (s *scan) variables() error {
	return s.each("variable", func(item resource) error {
		entry := record.SecretEntry{
			Key: s.key("conjur-variable", item.ID), Unit: instance(UnitVariables),
			Kind: kindVariable, DisplayName: name(item.ID),
			Class: record.ClassSecret,
			Store: record.Ref{
				Key:     "conjur-policy:" + s.host + "/" + item.Policy,
				RefKind: record.RefResource, DisplayName: name(item.Policy),
			},
			CreatedAt: utc(item.CreatedAt), Expiry: record.ExpiryNone, State: record.CredentialActive,
			Attributes: map[string]any{
				"policy": name(item.Policy), "version_count": len(item.Secrets),
			},
		}
		if n := len(item.Secrets); n > 0 && item.Secrets[n-1].ExpiresAt != nil {
			entry.Expiry = item.Secrets[n-1].ExpiresAt.UTC().Format(time.RFC3339)
		}
		return s.Track(s.Emit.SecretEntry(entry))
	})
}

// permissions records each privilege that a host has on a variable. Privileges
// of users, groups and layers are left out, because Ilune does not look up who
// belongs to them.
func (s *scan) permissions() error {
	return s.each("variable", func(item resource) error {
		for _, permission := range item.Permissions {
			if kind(permission.Role) != "host" {
				continue
			}
			err := s.Track(s.Emit.Relationship(record.Relationship{
				Key: s.key("conjur-grant", item.ID) + "/" + permission.Privilege + "/" +
					permission.Role,
				Unit: instance(UnitVariablePermissions), Rel: record.RelHasPermission,
				From: record.Ref{Key: s.key("conjur-host", permission.Role)},
				To: record.Ref{
					Key: s.key("conjur-variable", item.ID), RefKind: record.RefResource,
					DisplayName: name(item.ID),
				},
				Attributes: map[string]any{
					"grant": record.Ref{
						Key:     "conjur-privilege:" + permission.Privilege,
						RefKind: record.RefDefinition, DisplayName: permission.Privilege,
					},
					"grant_kind": "policy",
					"privileged": privilegedActions[permission.Privilege],
				},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// utc returns the time in UTC, or nil when Conjur gave none.
func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	moment := t.UTC()
	return &moment
}
