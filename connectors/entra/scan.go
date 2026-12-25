package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// Why a unit is not complete. not_available comes from sdk/fetch, and
// licence_required is only for Entra ID.
const (
	reasonNotAvailable    = fetch.ReasonNotAvailable
	reasonLicenceRequired = "licence_required"
)

type scan struct {
	fetch.Run
	graph  *graph
	tenant string
	now    time.Time

	// All service principals are listed once and shared between the units.
	principals       []servicePrincipal
	principalsErr    error
	principalsLoaded bool
	principalsWarned bool
	principalsByApp  map[string]servicePrincipal

	// The sign-in report is read once, because both usage units need it to tell
	// whether the tenant has usage data.
	activity       []servicePrincipalActivity
	activityErr    error
	activityLoaded bool

	resources map[string]resource
}

// cause handles two errors in Entra's own way: something that does not exist,
// and sign-in reports without the licence they need. sdk/fetch handles all
// other errors.
func cause(err error) fetch.Cause {
	switch {
	case errors.Is(err, errNoUsageData):
		return fetch.Cause{Reason: reasonLicenceRequired, Skip: true}
	case fetch.HasStatus(err, http.StatusNotFound):
		return fetch.Cause{Reason: reasonNotAvailable, Skip: true}
	default:
		return fetch.Cause{}
	}
}

func (s *scan) identity(identity record.Identity) error {
	return s.Track(s.Emit.Identity(identity))
}

func (s *scan) credential(credential record.Credential) error {
	return s.Track(s.Emit.Credential(credential))
}

func (s *scan) relationship(relationship record.Relationship) error {
	return s.Track(s.Emit.Relationship(relationship))
}

func (s *scan) usage(usage record.Usage) error {
	return s.Track(s.Emit.Usage(usage))
}

func decode[T any](raw json.RawMessage) (T, error) {
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		return value, fmt.Errorf("decode microsoft graph object: %w", err)
	}
	return value, nil
}

func list[T any](s *scan, path string, each func(T) error) error {
	return s.graph.list(s.Ctx, path, func(raw json.RawMessage) error {
		item, err := decode[T](raw)
		if err != nil {
			return err
		}
		return each(item)
	})
}

func decodeAll[T any](raw []json.RawMessage) ([]T, error) {
	items := make([]T, 0, len(raw))
	for _, item := range raw {
		value, err := decode[T](item)
		if err != nil {
			return nil, err
		}
		items = append(items, value)
	}
	return items, nil
}

func collect[T any](ctx context.Context, g *graph, path string) ([]T, error) {
	var items []T
	err := g.list(ctx, path, func(raw json.RawMessage) error {
		item, err := decode[T](raw)
		if err != nil {
			return err
		}
		items = append(items, item)
		return nil
	})
	return items, err
}

// servicePrincipals returns all service principals, including agent identities
// and other derived types, because any of them can hold grants and roles. It
// reads the list only once.
func (s *scan) servicePrincipals() ([]servicePrincipal, error) {
	if s.principalsLoaded {
		return s.principals, s.principalsErr
	}
	s.principalsLoaded = true
	const path = "/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType," +
		"accountEnabled,appOwnerOrganizationId,passwordCredentials,keyCredentials"
	s.principalsErr = list(s, path, func(sp servicePrincipal) error {
		s.principals = append(s.principals, sp)
		return nil
	})
	return s.principals, s.principalsErr
}

// principalOf returns an application's service principal in this tenant. known
// is false if the list could not be read.
func (s *scan) principalOf(appID string) (sp servicePrincipal, found, known bool) {
	if s.principalsByApp == nil {
		if s.Ctx.Err() != nil {
			return servicePrincipal{}, false, false
		}
		principals, err := s.servicePrincipals()
		if err != nil {
			return servicePrincipal{}, false, false
		}
		s.principalsByApp = make(map[string]servicePrincipal, len(principals))
		for _, sp := range principals {
			if sp.AppID != "" {
				s.principalsByApp[sp.AppID] = sp
			}
		}
	}
	sp, found = s.principalsByApp[appID]
	return sp, found, true
}

// warnUnknownPrincipals warns once that the service principal list could not be
// read. The units that use it stay complete, because they read all their own
// objects, but some details are unknown.
func (s *scan) warnUnknownPrincipals(known bool) error {
	if known || s.principalsWarned {
		return nil
	}
	s.principalsWarned = true
	return s.Warn(record.Warning{
		Code: "service_principals_unreadable", Count: 1,
		Message: fmt.Sprintf("could not read the service principal list (%v), so applications' "+
			"has_service_principal and agent identities' origin are unknown", s.principalsErr),
	})
}

// resource returns the service principal that a grant is made on. It reads each
// one only once.
func (s *scan) resource(id string) (resource, error) {
	if cached, ok := s.resources[id]; ok {
		return cached, nil
	}
	var res resource
	path := "/v1.0/servicePrincipals/" + id + "?$select=appId,displayName,appRoles"
	if err := s.graph.object(s.Ctx, path, &res); err != nil {
		return resource{}, err
	}
	s.resources[id] = res
	return res, nil
}

// Keys. An application is keyed by its appId, which is the same in every
// tenant. Other objects include the tenant in their key. Application and object
// IDs are lower-cased, because the Azure connector lower-cases them too.

func appKey(appID string) string {
	return "entra-app:" + strings.ToLower(appID)
}

func (s *scan) objectKey(id string) string {
	return "entra-object:" + s.tenant + "/" + strings.ToLower(id)
}

func (s *scan) scoped(namespace, id string) string {
	return namespace + ":" + s.tenant + "/" + id
}

// attributes builds an attribute map from name and value pairs, leaving out
// empty strings.
func attributes(pairs ...string) map[string]any {
	values := map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			values[pairs[i]] = pairs[i+1]
		}
	}
	return values
}
