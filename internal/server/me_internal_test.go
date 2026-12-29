package server

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ilunesec/ilune/internal/access"
)

// Input that the person can fix gets 400. An account that is not local gets
// 409.
func TestSelfServiceErrors(t *testing.T) {
	for _, err := range []error{access.ErrWrongPassword, access.ErrWeakPassword, access.ErrBadName} {
		var bad badRequestError
		if !errors.As(selfServiceError(fmt.Errorf("wrapped: %w", err)), &bad) {
			t.Errorf("%v is not a bad request", err)
		}
	}
	for _, err := range []error{access.ErrNotLocalAccount, access.ErrLocalAccountsOff} {
		var conflict conflictError
		if !errors.As(selfServiceError(err), &conflict) {
			t.Errorf("%v is not a conflict", err)
		}
	}
}

// Too many wrong passwords or bootstrap tokens get 429 with the reason.
func TestTooManyAttemptsIs429(t *testing.T) {
	h := &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/me/password", nil)
	for err, want := range map[error]string{
		access.ErrTooManyAttempts: "900", access.ErrCheckInProgress: "1",
		access.ErrTooManyClaims: "900", access.ErrClaimInProgress: "1",
	} {
		recorder := httptest.NewRecorder()
		h.writeError(recorder, request, selfServiceError(err))
		if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != want {
			t.Errorf("%v: status = %d, Retry-After %q; want 429 and %s", err, recorder.Code,
				recorder.Header().Get("Retry-After"), want)
		}
	}
}
