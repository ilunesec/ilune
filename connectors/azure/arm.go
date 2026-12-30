package azure

import (
	"fmt"
	"net/url"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// readFirstPage reads one page of a Resource Manager list and drops it. It is
// for Check, which only needs to know whether the list can be read. path is as
// for armList.
func (s *scan) readFirstPage(path string) error {
	var page struct{}
	_, err := s.client.Get(s.Ctx, s.armBase+path, &page)
	return err
}

// armList reads every page of a Resource Manager list and calls each for every
// item. path starts with a slash and includes the api-version. A next link must
// stay on the Resource Manager host. If it repeats, armList returns an error
// instead of reading the same pages again.
func armList[T any](s *scan, path string, each func(T) error) error {
	base, err := url.Parse(s.armBase)
	if err != nil {
		return fmt.Errorf("parse the Resource Manager address: %w", err)
	}
	next := s.armBase + path
	guard := fetch.NewPages("resource manager "+path, pageKey(next))
	for next != "" {
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if _, err := s.client.Get(s.Ctx, next, &page); err != nil {
			return err
		}
		for _, item := range page.Value {
			if err := each(item); err != nil {
				return err
			}
		}
		if next, err = sameHost(page.NextLink, base.Host); err != nil {
			return err
		}
		if err := guard.Next(pageKey(next)); err != nil {
			return err
		}
	}
	return nil
}
