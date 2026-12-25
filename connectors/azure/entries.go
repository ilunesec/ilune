package azure

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// item is one entry in a vault's list. It holds only metadata, and the list
// never returns a value.
type item struct {
	ID         string `json:"id"`
	KID        string `json:"kid"`
	Managed    bool   `json:"managed"`
	Thumbprint string `json:"x5t"`
	Attributes struct {
		Enabled   *bool  `json:"enabled"`
		NotBefore *int64 `json:"nbf"`
		Expires   *int64 `json:"exp"`
		Created   *int64 `json:"created"`
		Updated   *int64 `json:"updated"`
		// RecoveryLevel says how a deleted entry can be recovered, such as
		// Recoverable+Purgeable.
		RecoveryLevel string `json:"recoveryLevel"`
	} `json:"attributes"`
}

type itemPage struct {
	Value    []item `json:"value"`
	NextLink string `json:"nextLink"`
}

func (s *scan) listPages(v vault, host string, c collection, tally *vaultTally) error {
	next := "https://" + host + "/" + c.object + "?api-version=" + vaultAPIVersion
	guard := fetch.NewPages(host+"/"+c.object, pageKey(next))
	for next != "" {
		var page itemPage
		if _, err := s.client.Get(s.Ctx, next, &page); err != nil {
			return err
		}
		if err := s.emitPage(v, host, c, page.Value, tally); err != nil {
			return err
		}
		var err error
		if next, err = sameHost(page.NextLink, host); err != nil {
			return err
		}
		if err := guard.Next(pageKey(next)); err != nil {
			return err
		}
	}
	return nil
}

func (s *scan) emitPage(
	v vault, host string, c collection, items []item, tally *vaultTally,
) error {
	unit := vaultUnit(c.unitID, v)
	v, err := s.withInheritedScopes(v, unit)
	if err != nil {
		return err
	}
	for _, it := range items {
		if it.Managed {
			// A managed secret or key belongs to a certificate, which is
			// recorded in the certificates unit.
			continue
		}
		entry, ok := entryOf(v, host, it, c, unit)
		if !ok {
			continue
		}
		tally.addUnjudged(entry)
		if err := s.details(host, c, entry.DisplayName, &entry); err != nil {
			if s.Fatal(err) {
				return err
			}
			tally.missed.add(err)
		}
		if err := s.Track(s.Emit.SecretEntry(entry)); err != nil {
			return err
		}
	}
	return nil
}

// withInheritedScopes gives an Azure RBAC vault the scopes above its
// subscription whose role assignments reach it. It also says if some could not
// be read, and which scopes have a role that Ilune could not judge.
func (s *scan) withInheritedScopes(v vault, unit record.Unit) (vault, error) {
	if !v.Properties.RBAC {
		return v, nil
	}
	var err error
	v.inheritedScopes, v.inheritedUnread, err = s.inheritedScopes(unit)
	v.unjudgedScopes = s.assignments().unjudgedScopes
	return v, err
}

// entryAccessScopes returns an entry's access scopes, and whether inherited
// access was not read. If Ilune could not judge a role on one of the scopes, it
// returns no scopes, because the list of who has access would be incomplete. It
// then returns false too. Otherwise ingestion would keep earlier scopes and
// show the access as known.
func entryAccessScopes(v vault, c collection, name string) ([]string, bool) {
	scopes := accessScopes(v, c, name)
	for _, scope := range scopes {
		if v.unjudgedScopes[scope] {
			return nil, false
		}
	}
	return scopes, v.inheritedUnread
}

// sameHost returns the next page link only if it stays on host and has no user
// name, so that a link cannot send the credential elsewhere.
func sameHost(link, host string) (string, error) {
	if link == "" {
		return "", nil
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil ||
		hostPort(parsed.Host) != hostPort(host) {
		return "", fmt.Errorf("%s returned a next page link to another host or with user info", host)
	}
	return link, nil
}

// pageKey adds the default port to a link, so that a link with port 443 and one
// without count as the same page.
func pageKey(link string) string {
	parsed, err := url.Parse(link)
	if link == "" || err != nil {
		return link
	}
	parsed.Host = hostPort(parsed.Host)
	return parsed.String()
}

// hostPort returns the host in lower case, with port 443 added if there is
// none. Key Vault's next links name the port and vault URIs do not.
func hostPort(host string) string {
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, "443"
	}
	return strings.ToLower(name) + ":" + port
}

// entryOf builds a secret entry from a list item. The name is the last part of
// the item's ID.
func entryOf(
	v vault, host string, it item, c collection, unit record.Unit,
) (record.SecretEntry, bool) {
	identifier := it.ID
	if identifier == "" {
		identifier = it.KID
	}
	name := itemName(identifier)
	if name == "" {
		return record.SecretEntry{}, false
	}
	entry := record.SecretEntry{
		Key:         c.namespace + ":" + strings.ToLower(host) + "/" + name,
		Unit:        unit,
		Kind:        c.kind,
		Class:       c.class,
		Store:       v.store(),
		DisplayName: name,
		CreatedAt:   unixTime(it.Attributes.Created),
		UpdatedAt:   unixTime(it.Attributes.Updated),
		Expiry:      record.ExpiryNone,
		State:       entryState(it.Attributes.Enabled),
		Attributes:  entryAttributes(v, it),
	}
	// When inherited access was not read, ingestion keeps scopes of earlier reads.
	entry.AccessScopes, entry.InheritedAccessUnread = entryAccessScopes(v, c, name)
	if expires := unixTime(it.Attributes.Expires); expires != nil {
		entry.Expiry = expires.Format(time.RFC3339)
	}
	return entry, true
}

func entryState(enabled *bool) record.CredentialState {
	switch {
	case enabled == nil:
		return record.CredentialStateUnknown
	case *enabled:
		return record.CredentialActive
	default:
		return record.CredentialInactive
	}
}

func entryAttributes(v vault, it item) map[string]any {
	attributes := map[string]any{"vault": v.Name}
	if notBefore := unixTime(it.Attributes.NotBefore); notBefore != nil {
		attributes["not_before"] = notBefore.Format(time.RFC3339)
	}
	if it.Thumbprint != "" {
		attributes["thumbprint"] = it.Thumbprint
	}
	if it.Attributes.RecoveryLevel != "" {
		attributes["recovery_level"] = it.Attributes.RecoveryLevel
	}
	return attributes
}

// itemName returns the name, such as db-password, from
// https://myvault.vault.azure.net/secrets/db-password.
func itemName(identifier string) string {
	parsed, err := url.Parse(identifier)
	if err != nil {
		return ""
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) != 2 {
		return ""
	}
	return segments[1]
}

func unixTime(seconds *int64) *time.Time {
	if seconds == nil {
		return nil
	}
	t := time.Unix(*seconds, 0).UTC()
	return &t
}
