package akeyless

import (
	"encoding/json"
	"fmt"
	"slices"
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
	client *fetch.Client
}

// pageRequest returns the request body for one page of a list. An empty token
// asks for the first page. Check uses it too, so that it tests the same request
// as the scan.
func pageRequest(path, token string) ([]byte, error) {
	request := map[string]any{"json": true}
	if token != "" {
		request["pagination-token"] = token
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", path, err)
	}
	return body, nil
}

// list reads a list page by page, with POSTs. If Akeyless sends the same
// next_page token twice, the pages loop, so list returns an error and the unit
// is not complete.
func list[P any](s *scan, path string, next func(P) string, each func(P) error) error {
	token := ""
	guard := fetch.NewPages("akeyless "+path, "")
	for {
		body, err := pageRequest(path, token)
		if err != nil {
			return err
		}
		var page P
		if _, err := s.client.Post(s.Ctx, s.base+path, nil, body, &page); err != nil {
			return err
		}
		if err := each(page); err != nil {
			return err
		}
		token = next(page)
		if err := guard.Next(token); err != nil {
			return err
		}
		if token == "" {
			return nil
		}
	}
}

type authMethod struct {
	Name       string     `json:"auth_method_name"`
	AccessID   string     `json:"auth_method_access_id"`
	CreatedAt  *time.Time `json:"creation_date"`
	AccessInfo struct {
		RulesType string `json:"rules_type"`
	} `json:"access_info"`
}

type authMethodPage struct {
	AuthMethods []authMethod `json:"auth_methods"`
	NextPage    string       `json:"next_page"`
}

func (s *scan) authKey(accessID string) string {
	return "akeyless-auth:" + s.host + "/" + accessID
}

func (s *scan) authMethods() error {
	return list(s, listAuthMethods, func(p authMethodPage) string { return p.NextPage },
		func(p authMethodPage) error {
			for _, method := range p.AuthMethods {
				err := s.Track(s.Emit.Identity(record.Identity{
					Key: s.authKey(method.AccessID), Unit: instance(UnitAuthMethods),
					Kind: kindAuthMethod, Category: record.CategoryWorkload,
					DisplayName: method.Name, SourceState: record.SourceStateEnabled,
					Origin: record.OriginInternal, CreatedAt: utc(method.CreatedAt),
					Attributes: map[string]any{"auth_type": method.AccessInfo.RulesType},
				}))
				if err != nil {
					return err
				}
			}
			return nil
		})
}

// item holds what Ilune reads about an item. The list never includes secret
// values. Ilune does not read the description or tags, which are free text, or
// the public value.
type item struct {
	Name       string     `json:"item_name"`
	ID         int64      `json:"item_id"`
	Type       string     `json:"item_type"`
	Enabled    *bool      `json:"is_enabled"`
	AutoRotate bool       `json:"auto_rotate"`
	CreatedAt  *time.Time `json:"creation_date"`
	ModifiedAt *time.Time `json:"modification_date"`
}

// keyTypePrefixes start the item types of encryption keys, such as AES256GCM or
// RSA2048.
var keyTypePrefixes = []string{"AES", "RSA", "EC", "GPG", "CLASSIC_KEY"}

func classOf(itemType string) record.EntryClass {
	switch {
	case itemType == "CERTIFICATE":
		return record.ClassCertificate
	case slices.ContainsFunc(keyTypePrefixes, func(prefix string) bool {
		return strings.HasPrefix(itemType, prefix)
	}):
		return record.ClassKey
	default:
		return record.ClassSecret
	}
}

type itemPage struct {
	Items    []item `json:"items"`
	NextPage string `json:"next_page"`
}

func (s *scan) items() error {
	return list(s, listItems, func(p itemPage) string { return p.NextPage }, func(p itemPage) error {
		for _, it := range p.Items {
			state := record.CredentialStateUnknown
			if it.Enabled != nil {
				state = record.CredentialInactive
				if *it.Enabled {
					state = record.CredentialActive
				}
			}
			err := s.Track(s.Emit.SecretEntry(record.SecretEntry{
				Key: "akeyless-item:" + s.host + "/" + it.Name, Unit: instance(UnitItems),
				Kind: kindItem, DisplayName: it.Name,
				Class: classOf(it.Type),
				Store: record.Ref{
					Key: "akeyless-account:" + s.host, RefKind: record.RefResource, DisplayName: s.host,
				},
				CreatedAt: utc(it.CreatedAt), UpdatedAt: utc(it.ModifiedAt),
				Expiry: record.ExpiryUnknown, State: state,
				Attributes: map[string]any{"item_type": it.Type, "auto_rotate": it.AutoRotate},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

type role struct {
	Name  string `json:"role_name"`
	Rules struct {
		PathRules []pathRule `json:"path_rules"`
	} `json:"rules"`
	AuthMethods []struct {
		AccessID string `json:"auth_method_access_id"`
		Name     string `json:"auth_method_name"`
	} `json:"role_auth_methods_assoc"`
}

type pathRule struct {
	Path         string   `json:"path"`
	Type         string   `json:"type"`
	Capabilities []string `json:"capabilities"`
}

type rolePage struct {
	Roles    []role `json:"roles"`
	NextPage string `json:"next_page"`
}

// roleRules records which paths each auth method may use through its roles. A
// rule that allows more than listing is privileged. For example, read lets the
// holder read the values.
func (s *scan) roleRules() error {
	return list(s, listRoles, func(p rolePage) string { return p.NextPage }, func(p rolePage) error {
		for _, r := range p.Roles {
			if err := s.roleGrants(r); err != nil {
				return err
			}
		}
		return nil
	})
}

// rulePath joins a rule's type and path with exactly one slash. A path without
// a leading slash then gives the same result as one with it.
func rulePath(rule pathRule) string {
	return rule.Type + "/" + strings.TrimPrefix(rule.Path, "/")
}

// maxRolePairs limits the grants for one role. There is one grant for each pair
// of auth method and path rule. A role over the limit gets no grants and a
// warning, and the unit ends partial.
const maxRolePairs = 10_000

func (s *scan) roleGrants(r role) error {
	if pairs := len(r.AuthMethods) * len(r.Rules.PathRules); pairs > maxRolePairs {
		s.Limit()
		return s.Warn(record.Warning{
			Code: "role_too_large", Unit: instance(UnitRoleRules), Count: 1,
			Message: fmt.Sprintf("role %s has %d pairs of auth methods and path rules, more "+
				"than %d; its grants were not recorded", r.Name, pairs, maxRolePairs),
		})
	}
	for _, method := range r.AuthMethods {
		for _, rule := range r.Rules.PathRules {
			if err := s.Ctx.Err(); err != nil {
				return err
			}
			capabilities := slices.Clone(rule.Capabilities)
			slices.Sort(capabilities)
			err := s.Track(s.Emit.Relationship(record.Relationship{
				Key: "akeyless-grant:" + s.host + "/" + r.Name + "/" + method.AccessID + "/" +
					rulePath(rule),
				Unit: instance(UnitRoleRules), Rel: record.RelHasPermission,
				From: record.Ref{Key: s.authKey(method.AccessID), DisplayName: method.Name},
				To: record.Ref{
					Key:     "akeyless-path:" + s.host + "/" + rulePath(rule),
					RefKind: record.RefResource, DisplayName: rule.Path,
				},
				Attributes: map[string]any{
					"grant": record.Ref{
						Key: "akeyless-role:" + s.host + "/" + r.Name, RefKind: record.RefDefinition,
						DisplayName: r.Name,
					},
					"grant_kind": "role", "capabilities": capabilities, "rule_type": rule.Type,
					"privileged": privileged(capabilities),
				},
			}))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// privileged reports whether a rule allows more than listing. A rule with deny
// allows nothing, because deny overrides the other capabilities.
func privileged(capabilities []string) bool {
	if slices.Contains(capabilities, "deny") {
		return false
	}
	return slices.ContainsFunc(capabilities, func(c string) bool { return c != "list" })
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
