package cli

import (
	"net/http"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// NoRedirectClient returns a client that does not follow redirects. The caller
// gets the redirect response. If the redirect's Location is not a valid URL,
// the request fails with an error that does not show it, because it could hold
// a secret.
func NoRedirectClient() *http.Client {
	return &http.Client{
		Transport: fetch.CheckLocations(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
