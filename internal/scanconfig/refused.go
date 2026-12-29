package scanconfig

import (
	"errors"
	"net/http"

	"golang.org/x/oauth2"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// markRefused marks err if another sign-in cannot help, so that fetch.Client
// does not try the request again.
func markRefused(refused bool, err error) error {
	if refused {
		return &fetch.RefusedSignInError{Err: err}
	}
	return err
}

// refusedAnswer reports whether a token endpoint's answer refuses the
// credential, so that another try cannot help. code is the OAuth 2.0 error
// code, if the answer has one. An endpoint can send these statuses with a code
// that asks for another try.
func refusedAnswer(status int, code string) bool {
	if code == "temporarily_unavailable" || code == "server_error" {
		return false
	}
	return status == http.StatusBadRequest || status == http.StatusUnauthorized ||
		status == http.StatusForbidden
}

// endpointRefused applies refusedAnswer to a failure from the oauth2 library,
// which Google's sign-in also uses. A failure with no answer, such as a
// timeout, is never a refusal.
func endpointRefused(err error) bool {
	var failed *oauth2.RetrieveError
	return errors.As(err, &failed) && failed.Response != nil &&
		refusedAnswer(failed.Response.StatusCode, failed.ErrorCode)
}
