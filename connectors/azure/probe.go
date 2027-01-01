package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// The inner error codes of a refused Key Vault request that Ilune knows. A vault
// with access policies answers AccessDenied, and an Azure RBAC vault
// ForbiddenByRbac.
//
// Microsoft lists AccessDenied and ForbiddenByFirewall here:
// https://learn.microsoft.com/azure/key-vault/general/common-error-codes
// It shows ForbiddenByRbac in its examples for role conditions:
// https://learn.microsoft.com/azure/key-vault/general/rbac-abac#condition-examples
const (
	codeFirewall     = "ForbiddenByFirewall"
	codeByRBAC       = "ForbiddenByRbac"
	codeAccessDenied = "AccessDenied"
)

// refusedError is a vault's 403 with its inner error code, which says why.
type refusedError struct {
	err  error
	code string
}

func (e *refusedError) Error() string { return e.err.Error() }
func (e *refusedError) Unwrap() error { return e.err }

// innerCode reads only the inner error code of a Key Vault error. The message
// beside it is never read, so that it cannot reach any output.
func innerCode(body []byte) string {
	var failure struct {
		Error struct {
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &failure) != nil {
		return ""
	}
	return failure.Error.Inner.Code
}

// namelessError is a failure to read one item. Its message leaves out the
// item's name, which comes from the source.
type namelessError struct {
	err error
	// list is the address of the list that names the item.
	list string
}

func (e *namelessError) Error() string {
	var failure *fetch.StatusError
	if errors.As(e.err, &failure) {
		return fmt.Sprintf("reading one item of %s: HTTP %d", e.list, failure.Status)
	}
	return "reading one item of " + e.list + " failed"
}

func (e *namelessError) Unwrap() error { return e.err }

// detailsRead says whether Check could read the details of a key or
// certificate, which a scan records beside its name.
type detailsRead int

const (
	// detailsNotLacking: they were read, or the vault holds secrets.
	detailsNotLacking detailsRead = iota
	// detailsRefused: the names can be read, but not the details.
	detailsRefused
	// detailsUntried: there is no item to read them of.
	detailsUntried
)

// vaultProbe is one kind of object to ask one vault for, and its answer.
type vaultProbe struct {
	vault      vault
	collection collection
	details    detailsRead
	err        error
}

// probeVault is one vault probe while it runs.
type probeVault struct {
	// scan is a copy whose requests end at the probe's time limit.
	scan scan
	host string
	// status and code are those of the last answer that was not successful.
	status int
	code   string
}

// probe asks a vault for its list of one kind of object, and for one key or
// certificate of it, as a scan does. It never asks for a secret's value. It
// gives up after probeLimit, so that a vault that does not answer holds up no
// other.
func (s *scan) probe(v vault, c collection) (detailsRead, error) {
	host, err := s.vaultHost(v)
	if err != nil {
		return detailsNotLacking, err
	}
	ctx, cancel := context.WithTimeout(s.Ctx, s.probeLimit)
	defer cancel()
	p := &probeVault{scan: *s, host: host}
	client := *s.client
	client.Classify = func(got int, body []byte) int {
		p.status, p.code = got, innerCode(body)
		return got
	}
	p.scan.Ctx, p.scan.client = ctx, &client

	name, err := p.firstName(c)
	switch {
	case err != nil:
		return detailsNotLacking, p.answer(err, c)
	case c.class == record.ClassSecret:
		return detailsNotLacking, nil
	case name == "":
		return detailsUntried, nil
	}
	p.status, p.code = 0, ""
	err = p.scan.getItem(host, c, name, nil)
	switch {
	case err == nil:
		return detailsNotLacking, nil
	case p.status == http.StatusForbidden && p.code != codeFirewall:
		return detailsRefused, nil
	}
	return detailsNotLacking, &namelessError{err: p.answer(err, c), list: host + "/" + c.object}
}

// firstName reads the list and returns the name of the first item whose details
// a scan reads, or "" if there is none. Secrets have no details, so their first
// page is enough. Key Vault may send an empty page before a full one.
func (p *probeVault) firstName(c collection) (string, error) {
	size := "25"
	if c.class == record.ClassSecret {
		size = "1"
	}
	next := "https://" + p.host + "/" + c.object + "?api-version=" + vaultAPIVersion +
		"&maxresults=" + size
	guard := fetch.NewPages(p.host+"/"+c.object, pageKey(next))
	for next != "" {
		var page itemPage
		// An answer for an earlier page says nothing about this one.
		p.status, p.code = 0, ""
		if _, err := p.scan.client.Get(p.scan.Ctx, next, &page); err != nil {
			return "", err
		}
		if c.class == record.ClassSecret {
			break
		}
		if name := detailedName(page.Value); name != "" {
			return name, nil
		}
		var err error
		if next, err = sameHost(page.NextLink, p.host); err != nil {
			return "", err
		}
		if err := guard.Next(pageKey(next)); err != nil {
			return "", err
		}
	}
	return "", nil
}

// detailedName returns the name of the first item that a scan records. A
// managed key belongs to a certificate, and a scan skips it.
func detailedName(items []item) string {
	for _, it := range items {
		if it.Managed {
			continue
		}
		identifier := it.ID
		if identifier == "" {
			identifier = it.KID
		}
		if name := itemName(identifier); name != "" {
			return name
		}
	}
	return ""
}

// answer adds to a failed request what the vault last answered.
func (p *probeVault) answer(err error, c collection) error {
	switch {
	case p.status == http.StatusForbidden:
		return &refusedError{err: err, code: p.code}
	case p.status != 0 && errors.Is(err, context.DeadlineExceeded):
		// The limit passed while waiting to try again, so the answer stands.
		return &fetch.StatusError{Status: p.status, Path: p.host + "/" + c.object}
	}
	return err
}
