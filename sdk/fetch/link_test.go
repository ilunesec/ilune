package fetch_test

import (
	"net/http"
	"testing"

	"github.com/ilunesec/ilune/sdk/fetch"
)

func TestNextLink(t *testing.T) {
	tests := map[string]string{
		`<https://h/x?page=2>; rel="next", <https://h/x?page=9>; rel="last"`: "https://h/x?page=2",
		`<https://h/x?page=1>; rel="prev", <https://h/x?page=3>; rel=next`:   "https://h/x?page=3",
		`<https://h/x?page=9>; rel="last"`:                                   "",
		`garbage`:                                                            "",
		``:                                                                   "",
	}
	for value, want := range tests {
		header := http.Header{}
		if value != "" {
			header.Set("Link", value)
		}
		if got := fetch.NextLink(header); got != want {
			t.Errorf("NextLink(%q) = %q, want %q", value, got, want)
		}
	}
}
