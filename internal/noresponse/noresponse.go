// Package noresponse marks a request that got no response at all, unlike one
// that failed while its response was read. Only such a failure can show that a
// source is unreachable. The client of sdk/fetch marks its requests, and a
// sign-in test marks those of its transport, so that both give the same reason.
package noresponse

// Error is a request that got no response.
type Error struct{ Err error }

func (e *Error) Error() string { return e.Err.Error() }

// Unwrap returns the transport's error.
func (e *Error) Unwrap() error { return e.Err }
