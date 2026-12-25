package vault

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
)

type secretMount struct {
	// Path is the mount path with its trailing slash, such as "secret/".
	Path    string
	Type    string            `json:"type"`
	Options map[string]string `json:"options"`
}

// readKVMounts returns the KV version 2 engines, sorted by path. It skips KV
// version 1, which has no metadata except names.
func readKVMounts(ctx context.Context, vault *client) ([]secretMount, error) {
	var byPath map[string]secretMount
	if err := vault.read(ctx, "sys/mounts", &byPath); err != nil {
		return nil, err
	}
	var mounts []secretMount
	for path, mount := range byPath {
		if mount.Type == "kv" && mount.Options["version"] == "2" {
			mount.Path = path
			mounts = append(mounts, mount)
		}
	}
	slices.SortFunc(mounts, func(a, b secretMount) int { return strings.Compare(a.Path, b.Path) })
	return mounts, nil
}

// kvSecrets records every secret in every KV version 2 engine. It reads only
// metadata paths, which never return a value.
func (s *scan) kvSecrets() error {
	if err := s.loadCluster(); err != nil {
		return err
	}
	mounts, err := readKVMounts(s.Ctx, s.vault)
	if err != nil {
		return err
	}
	for _, mount := range mounts {
		if err := s.walkKV(mount, ""); err != nil {
			return err
		}
	}
	return nil
}

// walkKV records the secrets in a folder and its subfolders, whose names end in
// a slash.
func (s *scan) walkKV(mount secretMount, folder string) error {
	keys, err := s.vault.list(s.Ctx, mount.Path+"metadata/"+escapeKVPath(folder))
	if err != nil {
		return err
	}
	slices.Sort(keys)
	for _, key := range keys {
		if strings.HasSuffix(key, "/") {
			err = s.walkKV(mount, folder+key)
		} else {
			err = s.kvEntry(mount, folder+key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// kvMetadata is the part of a KV version 2 metadata response that Ilune uses.
// Custom metadata is free text and is not read.
type kvMetadata struct {
	CreatedTime    string `json:"created_time"`
	UpdatedTime    string `json:"updated_time"`
	CurrentVersion int    `json:"current_version"`
	Versions       map[string]struct {
		DeletionTime string `json:"deletion_time"`
		Destroyed    bool   `json:"destroyed"`
	} `json:"versions"`
}

func (s *scan) kvEntry(mount secretMount, name string) error {
	var meta kvMetadata
	if err := s.vault.read(s.Ctx, mount.Path+"metadata/"+escapeKVPath(name), &meta); err != nil {
		return err
	}
	return s.Track(s.Emit.SecretEntry(record.SecretEntry{
		Key:         "vault-kv-secret:" + s.cluster + "/" + mount.Path + name,
		Unit:        instance(UnitKVSecrets),
		Kind:        kindKVSecret,
		Class:       record.ClassSecret,
		Store:       s.mountRef(mount),
		DisplayName: name,
		CreatedAt:   parseTime(meta.CreatedTime),
		UpdatedAt:   parseTime(meta.UpdatedTime),
		Expiry:      record.ExpiryNone,
		State:       kvState(meta, s.now),
		Attributes: map[string]any{
			"mount":           strings.TrimSuffix(mount.Path, "/"),
			"current_version": meta.CurrentVersion,
			"version_count":   len(meta.Versions),
		},
	}))
}

func (s *scan) mountRef(mount secretMount) record.Ref {
	path := strings.TrimSuffix(mount.Path, "/")
	return record.Ref{
		Key:         "vault-mount:" + s.cluster + "/" + path,
		RefKind:     record.RefResource,
		DisplayName: path,
	}
}

func kvState(meta kvMetadata, now time.Time) record.CredentialState {
	current, ok := meta.Versions[strconv.Itoa(meta.CurrentVersion)]
	switch {
	case !ok:
		return record.CredentialStateUnknown
	case current.Destroyed:
		return record.CredentialInactive
	}
	deleted := parseTime(current.DeletionTime)
	if deleted != nil && !deleted.After(now) {
		return record.CredentialInactive
	}
	return record.CredentialActive
}

func parseTime(value string) *time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil
	}
	parsed = parsed.UTC()
	return &parsed
}

// escapeKVPath escapes each segment of a secret path, keeping the slashes.
func escapeKVPath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

func probeKV(ctx context.Context, vault *client) error {
	mounts, err := readKVMounts(ctx, vault)
	if err != nil {
		return err
	}
	for _, mount := range mounts {
		if _, err := vault.list(ctx, mount.Path+"metadata/"); err != nil {
			return err
		}
	}
	return nil
}
