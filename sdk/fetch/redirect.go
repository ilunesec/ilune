package fetch

import (
	"errors"
	"fmt"
	"net/http"
)

// LocationError is a redirect whose Location is not a URL. It shows only the
// status, because the header, and any path that the server chose, can contain a
// token.
type LocationError struct{ Status int }

func (e *LocationError) Error() string {
	return fmt.Sprintf("HTTP %d redirect with a Location that is not a URL; "+
		"check the address and any proxy in front of it", e.Status)
}

// NonRetriable tells the Azure SDK's retry policy not to retry, because the
// same redirect would come back. The policy looks for this method.
func (*LocationError) NonRetriable() {}

// CheckLocations wraps next so that a redirect whose Location is not a URL
// fails with a LocationError. If next is nil, it wraps http.DefaultTransport.
// Without this, net/http fails with an error that quotes the whole header,
// including the query, even if the client does not follow redirects. Other
// redirects pass through, and the client follows or refuses them as usual.
//
// The runtime wraps each source's client and the sign-in requests that it makes
// itself. It does not cover sign-ins that an SDK makes with its own client,
// such as an Azure managed identity or Google's metadata server. A client built
// elsewhere is covered only if it wraps its transport too.
//
// Every redirect status is checked, including 307 and 308. net/http would
// return those without following them if the request body cannot be sent again,
// but the caller would treat that as an error anyway.
func CheckLocations(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return locationCheck{next: next}
}

type locationCheck struct{ next http.RoundTripper }

// CloseIdleConnections passes the call on to the wrapped transport. http.Client
// looks for this method.
func (l locationCheck) CloseIdleConnections() {
	if closer, ok := l.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (l locationCheck) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := l.next.RoundTrip(request)
	if err != nil || !redirect(response.StatusCode) {
		return response, err
	}
	if _, err := response.Location(); err == nil || errors.Is(err, http.ErrNoLocation) {
		return response, nil
	}
	// The body is not drained, because a body that never ends would hide the
	// refusal.
	_ = response.Body.Close()
	return nil, &LocationError{Status: response.StatusCode}
}

// redirect reports whether net/http may follow a status, and so parse its
// Location.
func redirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}
