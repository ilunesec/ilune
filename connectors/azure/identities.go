package azure

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// armResource holds what Ilune reads about a resource and its managed
// identities.
type armResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Identity *struct {
		PrincipalID            string `json:"principalId"`
		UserAssignedIdentities map[string]struct {
			PrincipalID string `json:"principalId"`
		} `json:"userAssignedIdentities"`
	} `json:"identity"`
}

type attachment struct {
	principalID string
	assignment  string
}

// resourceIdentities records which resources run as a managed identity. A
// user-assigned identity without a principal ID cannot be recorded. The unit
// then ends incomplete and names the resource.
func (s *scan) resourceIdentities() error {
	var unkeyed []string
	err := armList(s, s.subscriptionPath()+"/resources?api-version="+resourcesAPIVersion,
		func(resource armResource) error {
			attached, missing := attachments(resource)
			if missing {
				unkeyed = append(unkeyed, resource.ID)
			}
			for _, a := range attached {
				if err := s.Track(s.Emit.Relationship(s.assignedTo(resource, a))); err != nil {
					return err
				}
			}
			return nil
		})
	if err != nil || len(unkeyed) == 0 {
		return err
	}
	return s.warnUnkeyed(unkeyed)
}

// attachments returns the identities of a resource, the system-assigned one
// first. missing is true if a user-assigned identity has no principal ID.
func attachments(resource armResource) (attached []attachment, missing bool) {
	if resource.Identity == nil {
		return nil, false
	}
	if resource.Identity.PrincipalID != "" {
		attached = append(attached, attachment{resource.Identity.PrincipalID, "system"})
	}
	ids := make([]string, 0, len(resource.Identity.UserAssignedIdentities))
	for id := range resource.Identity.UserAssignedIdentities {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		principal := resource.Identity.UserAssignedIdentities[id].PrincipalID
		if principal == "" {
			missing = true
			continue
		}
		attached = append(attached, attachment{principal, "user"})
	}
	return attached, missing
}

func (s *scan) assignedTo(resource armResource, a attachment) record.Relationship {
	id := strings.ToLower(resource.ID)
	principal := strings.ToLower(a.principalID)
	return record.Relationship{
		Key:  namespaceAttachment + ":" + id + "/" + principal,
		Unit: instanceOf(UnitResourceIdentities, s.subscription),
		Rel:  record.RelAssignedTo,
		From: record.Ref{Key: "entra-object:" + s.tenant + "/" + principal},
		To: record.Ref{
			Key: namespaceResource + ":" + id, RefKind: record.RefResource, DisplayName: resource.Name,
		},
		Attributes: map[string]any{
			"assignment":    a.assignment,
			"resource_type": strings.ToLower(resource.Type),
		},
	}
}

func (s *scan) warnUnkeyed(resources []string) error {
	err := s.Warn(record.Warning{
		Code: "identity_unkeyed", Unit: instanceOf(UnitResourceIdentities, s.subscription),
		Count: len(resources),
		Message: fmt.Sprintf("Resource Manager listed a user-assigned identity without its "+
			"principal ID on %d resources, such as %s", len(resources), resources[0]),
	})
	if err != nil {
		return err
	}
	return fmt.Errorf("%d resources run as a user-assigned identity whose principal ID "+
		"Resource Manager did not return", len(resources))
}

func (s *scan) probeResources() error {
	var page struct{}
	_, err := s.client.Get(s.Ctx,
		s.armBase+s.subscriptionPath()+"/resources?api-version="+resourcesAPIVersion+"&$top=1",
		&page)
	return err
}
