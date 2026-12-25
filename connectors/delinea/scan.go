package delinea

import (
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

const pageSize = 500

// scan is the state of one Discover or Check call. Check emits nothing, so it
// leaves the emitter unset.
type scan struct {
	fetch.Run
	api    string
	host   string
	today  time.Time
	client *fetch.Client
}

// pages reads every page of a Secret Server list.
func pages[T any](s *scan, path string, filter url.Values, each func([]T) error) error {
	skip := 0
	for {
		query := url.Values{"paging.take": {strconv.Itoa(pageSize)}, "paging.skip": {strconv.Itoa(skip)}}
		for name, values := range filter {
			query[name] = values
		}
		var page struct {
			Records  []T  `json:"records"`
			HasNext  bool `json:"hasNext"`
			NextSkip int  `json:"nextSkip"`
		}
		if _, err := s.client.Get(s.Ctx, s.api+path+"?"+query.Encode(), &page); err != nil {
			return err
		}
		if err := each(page.Records); err != nil {
			return err
		}
		if !page.HasNext {
			return nil
		}
		if page.NextSkip <= skip {
			return fmt.Errorf("%s: hasNext with nextSkip %d, not past %d; the list may be incomplete",
				path, page.NextSkip, skip)
		}
		skip = page.NextSkip
	}
}

// secretSummary holds what Ilune reads from the secret search. It leaves out the
// extended fields, which can hold secret values.
type secretSummary struct {
	ID                  int        `json:"id"`
	Name                string     `json:"name"`
	FolderID            int        `json:"folderId"`
	FolderPath          string     `json:"folderPath"`
	Template            string     `json:"secretTemplateName"`
	Active              bool       `json:"active"`
	CreateDate          *time.Time `json:"createDate"`
	DaysUntilExpiration *int       `json:"daysUntilExpiration"`
	AutoChangeEnabled   *bool      `json:"autoChangeEnabled"`
	IsOutOfSync         bool       `json:"isOutOfSync"`
}

func (s *scan) secrets() error {
	return pages(s, "/secrets", nil, func(items []secretSummary) error {
		for _, item := range items {
			if err := s.Track(s.Emit.SecretEntry(s.secretEntry(item))); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *scan) secretEntry(item secretSummary) record.SecretEntry {
	state := record.CredentialInactive
	if item.Active {
		state = record.CredentialActive
	}
	entry := record.SecretEntry{
		Key:  "delinea-secret:" + s.host + "/" + strconv.Itoa(item.ID),
		Unit: instance(UnitSecrets), Kind: kindSecret, DisplayName: item.Name,
		Class: record.ClassSecret,
		Store: record.Ref{
			Key:     "delinea-folder:" + s.host + "/" + strconv.Itoa(item.FolderID),
			RefKind: record.RefResource, DisplayName: item.FolderPath,
		},
		CreatedAt: utc(item.CreateDate), Expiry: record.ExpiryNone, State: state,
		Attributes: map[string]any{"template": item.Template, "out_of_sync": item.IsOutOfSync},
	}
	// Secret Server gives the days left, not a date. Ilune counts from the start
	// of today, so that the date stays the same between scans.
	if days := item.DaysUntilExpiration; days != nil {
		entry.Expiry = s.today.AddDate(0, 0, *days).Format(time.RFC3339)
	}
	if item.AutoChangeEnabled != nil {
		entry.Attributes["auto_change"] = *item.AutoChangeEnabled
	}
	return entry
}

// user holds what Ilune reads about a user. It leaves out email addresses.
type user struct {
	ID                   int        `json:"id"`
	UserName             string     `json:"userName"`
	Enabled              bool       `json:"enabled"`
	IsApplicationAccount bool       `json:"isApplicationAccount"`
	Created              *time.Time `json:"created"`
	LastLogin            *time.Time `json:"lastLogin"`
}

var includeInactive = url.Values{"filter.includeInactive": {"true"}}

func (s *scan) userKey(id int) string {
	return "delinea-user:" + s.host + "/" + strconv.Itoa(id)
}

// applicationAccounts records the users that are application accounts. People
// are left out.
func (s *scan) applicationAccounts() error {
	return pages(s, "/users", includeInactive, func(items []user) error {
		for _, u := range items {
			if !u.IsApplicationAccount {
				continue
			}
			state := record.SourceStateDisabled
			if u.Enabled {
				state = record.SourceStateEnabled
			}
			err := s.Track(s.Emit.Identity(record.Identity{
				Key: s.userKey(u.ID), Unit: instance(UnitApplicationAccounts), Kind: kindAccount,
				Category: record.CategoryWorkload, DisplayName: u.UserName, SourceState: state,
				Origin: record.OriginInternal, CreatedAt: utc(u.Created),
				Attributes: map[string]any{"username": u.UserName},
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// accountUsage records each application account's last sign-in.
func (s *scan) accountUsage() error {
	return pages(s, "/users", includeInactive, func(items []user) error {
		for _, u := range items {
			if !u.IsApplicationAccount {
				continue
			}
			err := s.Track(s.Emit.Usage(record.Usage{
				Key: s.userKey(u.ID), Unit: instance(UnitAccountUsage), LastUsedAt: utc(u.LastLogin),
				Basis: "sign_in", Window: "account_lifetime",
			}))
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
