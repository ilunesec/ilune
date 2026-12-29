package scanconfig

import (
	"encoding/json"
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

// errorCode returns the OAuth 2.0 error code in the body of a token endpoint's
// answer, or "" if it has none. It reads nothing else from the body.
func errorCode(body []byte) string {
	var answer struct {
		Code string `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	return answer.Code
}

// endpointRefused applies refusedAnswer to a failure from the oauth2 library,
// which Google's sign-in also uses. A failure with no answer, such as a
// timeout, is never a refusal.
func endpointRefused(err error) bool {
	var failed *oauth2.RetrieveError
	if !errors.As(err, &failed) || failed.Response == nil {
		return false
	}
	code := failed.ErrorCode
	if code == "" {
		// A Google service account's sign-in leaves the code in the body.
		code = errorCode(failed.Body)
	}
	return refusedAnswer(failed.Response.StatusCode, code)
}
