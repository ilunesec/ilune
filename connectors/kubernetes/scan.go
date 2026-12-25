package kubernetes

import (
	"errors"
	"net/url"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const (
	rbacPath = "/apis/rbac.authorization.k8s.io/v1"
	pageSize = "500"
	// tokenSecretType is the type of a legacy service account token, which does
	// not expire.
	tokenSecretType = "kubernetes.io/service-account-token" //nolint:gosec // G101: a type name.
)

// privilegedRoles are the built-in ClusterRoles that give broad write or admin
// access. A binding to one is privileged.
var privilegedRoles = map[string]bool{"cluster-admin": true, "admin": true, "edit": true}

// systemNamespaces hold the components of Kubernetes itself. Their service
// accounts belong to the platform, not to the cluster's users.
var systemNamespaces = map[string]bool{
	"kube-system": true, "kube-public": true, "kube-node-lease": true,
}

func origin(namespace string) record.Origin {
	if systemNamespaces[namespace] {
		return record.OriginPlatform
	}
	return record.OriginInternal
}

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	base     string
	api      *fetch.Client
	metadata *fetch.Client

	cluster string
}

func (s *scan) run(unit record.Unit, enumerate func(*scan) error) error {
	return s.Unit(unit, func() error { return enumerate(s) })
}

// objectMeta holds what Ilune reads about an object. It leaves out labels and
// annotations, because kubectl can copy a secret's data into an annotation.
type objectMeta struct {
	Name      string    `json:"name"`
	Namespace string    `json:"namespace"`
	UID       string    `json:"uid"`
	Created   time.Time `json:"creationTimestamp"`
}

// loadCluster reads the UID of the kube-system namespace. Every key includes
// it, because names are only unique within one cluster. A failure is not kept,
// so the next unit tries again.
func (s *scan) loadCluster() error {
	if s.cluster != "" {
		return nil
	}
	var namespace struct {
		Metadata objectMeta `json:"metadata"`
	}
	if _, err := s.api.Get(s.Ctx, s.base+"/api/v1/namespaces/kube-system", &namespace); err != nil {
		return err
	}
	if namespace.Metadata.UID == "" {
		return errors.New("kubernetes: the kube-system namespace has no UID")
	}
	s.cluster = namespace.Metadata.UID
	return nil
}

// list reads every page of a list. selector is an optional field selector. If a
// continue token repeats, list returns an error instead of reading the same
// pages again.
func list[T any](s *scan, client *fetch.Client, path, selector string, each func([]T) error) error {
	if err := s.loadCluster(); err != nil {
		return err
	}
	next := ""
	guard := fetch.NewPages("kubernetes "+path, "")
	for {
		var page struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []T `json:"items"`
		}
		if _, err := client.Get(s.Ctx, s.base+path+"?"+listQuery(selector, next), &page); err != nil {
			return err
		}
		if err := each(page.Items); err != nil {
			return err
		}
		if err := guard.Next(page.Metadata.Continue); err != nil {
			return err
		}
		if page.Metadata.Continue == "" {
			return nil
		}
		next = page.Metadata.Continue
	}
}

func listQuery(selector, next string) string {
	query := url.Values{"limit": {pageSize}}
	if selector != "" {
		query.Set("fieldSelector", selector)
	}
	if next != "" {
		query.Set("continue", next)
	}
	return query.Encode()
}

func (s *scan) accountKey(namespace, name string) string {
	return namespaceAccount + ":" + s.cluster + "/" + namespace + "/" + name
}

func (s *scan) namespaceRef(namespace string) record.Ref {
	return record.Ref{
		Key:     "k8s-namespace:" + s.cluster + "/" + namespace,
		RefKind: record.RefResource, DisplayName: namespace,
	}
}

type serviceAccount struct {
	Metadata  objectMeta `json:"metadata"`
	Automount *bool      `json:"automountServiceAccountToken"`
}

func (s *scan) serviceAccounts() error {
	return list(s, s.api, "/api/v1/serviceaccounts", "", func(items []serviceAccount) error {
		for _, account := range items {
			meta := account.Metadata
			attributes := map[string]any{"namespace": meta.Namespace}
			if account.Automount != nil {
				attributes["automount_token"] = *account.Automount
			}
			created := meta.Created.UTC()
			err := s.Track(s.Emit.Identity(record.Identity{
				Key:         s.accountKey(meta.Namespace, meta.Name),
				Unit:        instance(UnitServiceAccounts),
				Kind:        kindAccount,
				Category:    record.CategoryWorkload,
				DisplayName: meta.Namespace + "/" + meta.Name,
				SourceState: record.SourceStateEnabled,
				Origin:      origin(meta.Namespace),
				CreatedAt:   &created,
				Attributes:  attributes,
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// tokenSecret holds a token secret's metadata, with only the one annotation
// that names its service account.
type tokenSecret struct {
	Metadata struct {
		objectMeta
		Annotations struct {
			Account string `json:"kubernetes.io/service-account.name"`
		} `json:"annotations"`
	} `json:"metadata"`
}

// tokenSecrets records each legacy token as a credential of its service
// account. These tokens never expire.
func (s *scan) tokenSecrets() error {
	return list(s, s.metadata, "/api/v1/secrets", "type="+tokenSecretType,
		func(items []tokenSecret) error {
			for _, secret := range items {
				meta := secret.Metadata
				created := meta.Created.UTC()
				err := s.Track(s.Emit.Credential(record.Credential{
					Key:  namespaceToken + ":" + s.cluster + "/" + meta.Namespace + "/" + meta.Name,
					Unit: instance(UnitServiceAccountTokens),
					Kind: record.CredentialToken,
					Holder: record.Ref{
						Key:     s.accountKey(meta.Namespace, meta.Annotations.Account),
						RefKind: record.RefIdentity,
					},
					CreatedAt:   &created,
					Expiry:      record.ExpiryNone,
					State:       record.CredentialActive,
					Identifiers: map[string]string{"secret_name": meta.Name},
					Attributes:  map[string]any{"namespace": meta.Namespace},
				}))
				if err != nil {
					return err
				}
			}
			return nil
		})
}

// secrets records every secret except service account tokens, which
// tokenSecrets records as credentials.
func (s *scan) secrets() error {
	tokens := map[string]bool{}
	err := list(s, s.metadata, "/api/v1/secrets", "type="+tokenSecretType,
		func(items []tokenSecret) error {
			for _, secret := range items {
				tokens[secret.Metadata.UID] = true
			}
			return nil
		})
	if err != nil {
		return err
	}
	return list(s, s.metadata, "/api/v1/secrets", "", func(items []struct {
		Metadata objectMeta `json:"metadata"`
	},
	) error {
		for _, secret := range items {
			if tokens[secret.Metadata.UID] {
				continue
			}
			if err := s.Track(s.Emit.SecretEntry(s.secretEntry(secret.Metadata))); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *scan) secretEntry(meta objectMeta) record.SecretEntry {
	created := meta.Created.UTC()
	return record.SecretEntry{
		Key:         namespaceSecret + ":" + s.cluster + "/" + meta.Namespace + "/" + meta.Name,
		Unit:        instance(UnitSecrets),
		Kind:        kindSecret,
		Class:       record.ClassSecret,
		Store:       s.namespaceRef(meta.Namespace),
		DisplayName: meta.Name,
		CreatedAt:   &created,
		Expiry:      record.ExpiryNone,
		State:       record.CredentialActive,
		Attributes:  map[string]any{"namespace": meta.Namespace},
	}
}

type binding struct {
	Metadata objectMeta `json:"metadata"`
	RoleRef  struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
}

// roleBindings records each role that is bound to a service account. Users and
// groups are people, so they are left out.
func (s *scan) roleBindings() error {
	for _, path := range []string{rbacPath + "/clusterrolebindings", rbacPath + "/rolebindings"} {
		err := list(s, s.api, path, "", func(items []binding) error {
			for _, b := range items {
				if err := s.bindingGrants(b); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) bindingGrants(b binding) error {
	scope := b.Metadata.Namespace
	target := s.namespaceRef(scope)
	if scope == "" {
		scope = "_cluster"
		target = record.Ref{
			Key: "k8s-cluster:" + s.cluster, RefKind: record.RefResource, DisplayName: "cluster",
		}
	}
	for _, subject := range b.Subjects {
		namespace, ok := subjectNamespace(subject.Kind, subject.Namespace, b.Metadata.Namespace)
		if !ok {
			continue
		}
		err := s.Track(s.Emit.Relationship(record.Relationship{
			Key: namespaceBinding + ":" + s.cluster + "/" + scope + "/" + b.Metadata.Name +
				"/" + namespace + "/" + subject.Name,
			Unit: instance(UnitRoleBindings),
			Rel:  record.RelHasPermission,
			From: record.Ref{Key: s.accountKey(namespace, subject.Name)},
			To:   target,
			Attributes: map[string]any{
				"grant":      s.roleRef(b),
				"grant_kind": "role",
				"privileged": b.RoleRef.Kind == "ClusterRole" && privilegedRoles[b.RoleRef.Name],
				"binding":    b.Metadata.Name,
			},
		}))
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) roleRef(b binding) record.Ref {
	key := "k8s-clusterrole:" + s.cluster + "/" + b.RoleRef.Name
	if b.RoleRef.Kind == "Role" {
		key = "k8s-role:" + s.cluster + "/" + b.Metadata.Namespace + "/" + b.RoleRef.Name
	}
	return record.Ref{Key: key, RefKind: record.RefDefinition, DisplayName: b.RoleRef.Name}
}

// subjectNamespace returns the namespace of a service account in a binding. A
// RoleBinding may leave it out, which means the binding's own namespace. A
// ClusterRoleBinding has no namespace to fall back on. It returns false for
// other kinds of subject, or if there is no namespace.
func subjectNamespace(kind, namespace, bindingNamespace string) (string, bool) {
	if kind != "ServiceAccount" {
		return "", false
	}
	if namespace == "" {
		namespace = bindingNamespace
	}
	return namespace, namespace != ""
}
