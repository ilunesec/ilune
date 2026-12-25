package fetch

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// BaseURL parses an address setting, such as a server's URL, into the base URL
// for requests. The result has https, a host and the path, without a trailing
// slash. Its String method keeps escapes such as %2F in the path.
//
// It refuses a query, a fragment and user info, because they would be dropped.
// Its errors show the value only through Quoted, so a password or token typed
// into the address never appears. setting is the setting's name, for errors.
// example is a valid address to show.
func BaseURL(setting, value, example string) (*url.URL, error) {
	if err := NoUserInfo(setting, value); err != nil {
		return nil, err
	}
	address, err := url.Parse(value)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s %s is not a URL such as %s", setting, Quoted(value), example)
	case address.Scheme != "https" || address.Hostname() == "":
		return nil, fmt.Errorf("%s %s is not an https address such as %s", setting,
			Quoted(value), example)
	case address.RawQuery != "" || address.ForceQuery || strings.Contains(value, "#"):
		return nil, fmt.Errorf("%s %s must not have a query or fragment", setting, Quoted(value))
	}
	address.Path = strings.TrimRight(address.Path, "/")
	address.RawPath = strings.TrimRight(address.RawPath, "/")
	return address, nil
}

// NoUserInfo refuses an address that contains an @. A password with /, ? or #
// in it makes it impossible to tell where the user info ends, so any @ is
// refused. Call this before other checks of the address, so that the user is
// told to remove the credential. If setting is not empty, the error names it.
func NoUserInfo(setting, value string) error {
	if !strings.Contains(value, "@") {
		return nil
	}
	return fmt.Errorf("%s must not hold an @: a user name or password never goes in an "+
		"address, and Ilune reads credentials from their own settings",
		strings.TrimSpace(setting+" "+Quoted(value)))
}

// notShown is what Quoted returns for a value that may hold a password.
const notShown = "(not shown, as it may hold a password)"

// Quoted returns a setting's value in a form that is safe to show in an error:
//
//   - a value with an @ is not shown, because url.Parse can get the end of
//     the user info wrong if a password contains /, ? or #
//   - an address with a host shows only its scheme, host and path, in
//     quotes, and never the query or fragment
//   - any other value with ? or # is not shown
//   - everything else is quoted as written
func Quoted(value string) string {
	if strings.Contains(value, "@") {
		return notShown
	}
	address, err := url.Parse(value)
	if err == nil && address.Host != "" {
		safe := url.URL{
			Scheme: address.Scheme, Host: address.Host,
			Path: address.Path, RawPath: address.RawPath,
		}
		return strconv.Quote(safe.String())
	}
	if strings.ContainsAny(value, "?#") {
		return notShown
	}
	return strconv.Quote(value)
}

// Hosts returns the host of an address setting as a one-host list, for
// sdk.Metadata.Hosts. The host is lower case and has no port. Hosts returns nil
// if BaseURL refuses value.
func Hosts(value string) []string {
	address, err := BaseURL("", value, "")
	if err != nil {
		return nil
	}
	return []string{strings.ToLower(address.Hostname())}
}

// SettingHosts returns a function for sdk.Metadata.Hosts. It gives the host of
// the address in the setting name, or of fallback if the setting is not set.
func SettingHosts(name, fallback string) func(settings map[string]string) []string {
	return func(settings map[string]string) []string {
		address := settings[name]
		if address == "" {
			address = fallback
		}
		return Hosts(address)
	}
}
