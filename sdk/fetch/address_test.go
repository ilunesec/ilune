package fetch_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/sdk/fetch"
)

const example = "https://vault.example.com"

func TestBaseURLKeepsTheEscapedPathWithoutATrailingSlash(t *testing.T) {
	for value, want := range map[string]string{
		"https://h.example.com":                "https://h.example.com",
		"https://h.example.com/":               "https://h.example.com",
		"https://h.example.com:8443/gitlab//":  "https://h.example.com:8443/gitlab",
		"https://h.example.com/a%2Fb/":         "https://h.example.com/a%2Fb",
		"https://h.example.com/a%3Fb%23c/root": "https://h.example.com/a%3Fb%23c/root",
	} {
		address, err := fetch.BaseURL("url", value, example)
		if err != nil {
			t.Errorf("BaseURL(%q) error = %v", value, err)
			continue
		}
		if got := address.String(); got != want {
			t.Errorf("BaseURL(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestBaseURLRefusesWhatWouldBeDropped(t *testing.T) {
	for value, want := range map[string]string{
		"http://h.example.com":        "not an https address",
		"https://":                    "not an https address",
		"https://:8443/":              "not an https address",
		"":                            "not an https address",
		"h.example.com":               "not an https address",
		"https://h.example.com/?x=1":  "query or fragment",
		"https://h.example.com/?":     "query or fragment",
		"https://h.example.com/#frag": "query or fragment",
		"https://h.example.com/#":     "query or fragment",
		"https://h.example.com:bad/":  "not a URL",
	} {
		_, err := fetch.BaseURL("url", value, example)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("BaseURL(%q) error = %v, want one containing %q", value, err, want)
		}
	}
}

// A password or token typed into an address is never quoted, even if the
// address cannot be parsed.
func TestBaseURLNeverQuotesSecrets(t *testing.T) {
	const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
	for value, want := range map[string]string{
		"https://user:" + marker + "@h.example":       "user name or password",
		"https://" + marker + "@h.example.com":        "user name or password",
		"https://u:" + marker + "@h.example:bad":      "must not hold an @",
		"https://h.example/?token=" + marker:          "query or fragment",
		"u:" + marker + "@h.example:8200":             "user name or password",
		"https://alice:1234?" + marker + "@h.example": "user name or password",
		"http://h.example/?token=" + marker:           "not an https address",
		"https://h.example/#" + marker:                "query or fragment",
		"https://h.example:bad/?token=" + marker:      "not a URL",
	} {
		_, err := fetch.BaseURL("url", value, example)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("BaseURL error = %v, want one containing %q", err, want)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("BaseURL error quotes the secret: %v", err)
		}
	}
}

// url.Parse can read these values in unexpected ways. Quoted must hide a
// password or token in all of them, and still show what is safe.
func TestQuoted(t *testing.T) {
	const marker = "SECRET-VALUE-MUST-NEVER-APPEAR"
	for _, value := range []string{
		"https://u:" + marker + "@h.example/x",
		"u:" + marker + "@h.example:8200",
		"alice:" + marker + "@h.example",
		"https:/u:" + marker + "@h.example",
		"https:///u:" + marker + "@h.example",
		"u:" + marker + "?x@h.example",
		"u:" + marker + "#x@h.example",
		"h.example:8200/?token=" + marker,
		"https://h:bad/?token=" + marker,
		"https://h.example/?token=" + marker,
		"https://h.example/#" + marker,
		"https://h.example/u:" + marker + "@x",
		"https://alice:1234?" + marker + "@h.example",
		"https://alice:99#" + marker + "@h.example",
		"https://alice:#" + marker + "@h.example",
	} {
		if got := fetch.Quoted(value); strings.Contains(got, marker) || strings.Contains(got, "alice") {
			t.Errorf("Quoted shows the secret or user: %s", got)
		}
	}
	for value, want := range map[string]string{
		"https://h.example:8200/v1?x=1": `"https://h.example:8200/v1"`,
		"vault.example.com":             `"vault.example.com"`,
		"1111-2222":                     `"1111-2222"`,
		"https://ilune@h.example/x":     "(not shown, as it may hold a password)",
		"ilune@h.example":               "(not shown, as it may hold a password)",
	} {
		if got := fetch.Quoted(value); got != want {
			t.Errorf("Quoted(%q) = %s, want %s", value, got, want)
		}
	}
}

func TestHostsGivesTheLowerCaseHostWithoutThePort(t *testing.T) {
	for value, want := range map[string][]string{
		"https://Vault.Example.com:8200/v1": {"vault.example.com"},
		"https://gitlab.example.com":        {"gitlab.example.com"},
		"http://vault.example.com":          nil,
		"https://user@vault.example.com":    nil,
		"not a url":                         nil,
		"":                                  nil,
	} {
		if got := fetch.Hosts(value); !slices.Equal(got, want) {
			t.Errorf("Hosts(%q) = %q, want %q", value, got, want)
		}
	}
}
