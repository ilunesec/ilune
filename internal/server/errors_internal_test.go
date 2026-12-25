package server

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/dexadmin"
)

// A reset Dex made but Ilune could not record tells the administrator to reset
// again, without the database's own error.
func TestUnrecordedResetSaysToResetAgain(t *testing.T) {
	h := &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		apiBase+"/users/password", nil)
	cause := fmt.Errorf("%w: %w", access.ErrResetNotRecorded, errors.New("pq: relation users"))
	h.writeError(recorder, request, cause)
	body := recorder.Body.String()
	if recorder.Code != http.StatusInternalServerError || !strings.Contains(body, "reset it again") ||
		strings.Contains(body, "relation users") {
		t.Errorf("response %d %s", recorder.Code, body)
	}
}

// A password change whose old sessions could not be ended tells the person to
// change it again, without Dex's own error.
func TestAChangeWithSessionsKeptSaysToChangeAgain(t *testing.T) {
	h := &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		apiBase+"/me/password", nil)
	cause := fmt.Errorf("%w: %w", dexadmin.ErrPasswordSessionsKept,
		errors.New("rpc error: code = Unavailable"))
	h.writeError(recorder, request, selfServiceError(cause))
	body := recorder.Body.String()
	if recorder.Code != http.StatusInternalServerError ||
		!strings.Contains(body, "change it again") || strings.Contains(body, "rpc error") {
		t.Errorf("response %d %s", recorder.Code, body)
	}
}

// A disable that Dex only half carried out, keeping either the sessions or the
// old password, tells the administrator to disable the account again, without
// Dex's own error.
func TestAHalfDoneDisableSaysToDisableAgain(t *testing.T) {
	h := &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, kept := range []error{dexadmin.ErrLockSessionsKept, dexadmin.ErrLockPasswordKept} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			apiBase+"/users/disable", nil)
		cause := fmt.Errorf("%w: %w", kept, errors.New("rpc error: code = Unavailable"))
		h.writeError(recorder, request, roleChangeError(cause))
		body := recorder.Body.String()
		if recorder.Code != http.StatusInternalServerError ||
			!strings.Contains(body, kept.Error()) || !strings.Contains(body, "disable it again") ||
			strings.Contains(body, "rpc error") {
			t.Errorf("for %q: response %d %s", kept, recorder.Code, body)
		}
	}
}
