package vault

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

type scan struct {
	fetch.Run
	vault *client
	now   time.Time

	// The cluster ID is shared by all units, and the auth methods by the role
	// units. Once read, each is kept for the rest of the scan. After a failure
	// the next unit tries again.
	cluster      string
	mounts       []authMount
	mountsLoaded bool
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

// loadCluster reads the Vault cluster's ID. Every key includes it, because
// names are only unique within one cluster. A failure is not kept, so the next
// unit tries again.
func (s *scan) loadCluster() error {
	if s.cluster != "" {
		return nil
	}
	var health struct {
		ClusterID string `json:"cluster_id"`
	}
	if err := s.vault.raw(s.Ctx, "sys/health?standbyok=true&perfstandbyok=true", &health); err != nil {
		return err
	}
	if health.ClusterID == "" {
		return errors.New("vault sys/health reported no cluster ID; is the Vault initialised?")
	}
	s.cluster = health.ClusterID
	return nil
}

type authMount struct {
	// Path is the mount path, which ends in a slash, such as "approle/".
	Path string
	Type string `json:"type"`
}

func (m authMount) rolesPath() string {
	return "auth/" + m.Path + "role"
}

func (m authMount) rolePath(role string) string {
	return m.rolesPath() + "/" + url.PathEscape(role)
}

// readMounts returns the enabled auth methods, sorted by path.
func readMounts(ctx context.Context, vault *client) ([]authMount, error) {
	var byPath map[string]authMount
	if err := vault.read(ctx, "sys/auth", &byPath); err != nil {
		return nil, err
	}
	mounts := make([]authMount, 0, len(byPath))
	for path, mount := range byPath {
		mount.Path = path
		mounts = append(mounts, mount)
	}
	slices.SortFunc(mounts, func(a, b authMount) int { return strings.Compare(a.Path, b.Path) })
	return mounts, nil
}

// eachMount calls enumerate for every auth method of the given types. If there
// are none, there is nothing to read, so the unit is complete.
func (s *scan) eachMount(methods []string, enumerate func(*scan, authMount) error) error {
	if err := s.loadCluster(); err != nil {
		return err
	}
	if !s.mountsLoaded {
		mounts, err := readMounts(s.Ctx, s.vault)
		if err != nil {
			return err
		}
		s.mounts, s.mountsLoaded = mounts, true
	}
	for _, mount := range s.mounts {
		if !slices.Contains(methods, mount.Type) {
			continue
		}
		if err := enumerate(s, mount); err != nil {
			return err
		}
	}
	return nil
}

// Every key has the cluster ID, the mount path and the role name, which
// together are unique.

func (s *scan) roleKey(namespace string, mount authMount, role string) string {
	return namespace + ":" + s.cluster + "/" + mount.Path + role
}
