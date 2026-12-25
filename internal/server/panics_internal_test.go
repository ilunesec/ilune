package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func panicking(before func(http.ResponseWriter)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		before(w)
		panic("boom")
	})
}

func quiet() *handlers {
	return &handlers{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func get() *http.Request {
	return httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		apiBase+"/sources", nil)
}

// A handler that panics is answered with a 500 problem, and the log names the
// request and the panic, instead of the connection closing with no answer.
func TestAPanicIsAnsweredWithAProblem(t *testing.T) {
	var logs bytes.Buffer
	h := &handlers{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	recorder := httptest.NewRecorder()
	h.recoverPanics(panicking(func(http.ResponseWriter) {})).ServeHTTP(recorder, get())
	if recorder.Code != http.StatusInternalServerError ||
		recorder.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("a panic = %d %q, want 500 application/problem+json", recorder.Code,
			recorder.Header().Get("Content-Type"))
	}
	if log := logs.String(); !strings.Contains(log, "path="+apiBase+"/sources") ||
		!strings.Contains(log, "boom") {
		t.Errorf("the log does not name the request and the panic: %q", log)
	}
}

// http.ErrAbortHandler aborts a response on purpose and is passed on.
func TestAnAbortedHandlerIsNotAnswered(t *testing.T) {
	handler := quiet().recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer func() {
		value := recover()
		if err, ok := value.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want http.ErrAbortHandler passed on", value)
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), get())
}

// If a response has started, the connection is aborted, so that a 500 is not
// added to the body.
func TestAPanicAfterTheAnswerStartedAbortsIt(t *testing.T) {
	recorder := httptest.NewRecorder()
	defer func() {
		value := recover()
		if err, ok := value.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want the connection aborted", value)
		}
		if body := recorder.Body.String(); body != "partial" {
			t.Errorf("body = %q, want only what the handler wrote", body)
		}
	}()
	quiet().recoverPanics(panicking(func(w http.ResponseWriter) {
		_, _ = w.Write([]byte("partial"))
	})).ServeHTTP(recorder, get())
}

// A panic's 500 keeps the headers that were set before the handler ran, such as
// CORS headers. Changes that the handler made to headers are undone.
func TestAPanicAnswerHasTheHeadersSetBeforeTheHandler(t *testing.T) {
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Access-Control-Allow-Origin", "https://ui.example.test")
	recorder.Header().Set("Vary", "Origin")
	quiet().recoverPanics(panicking(func(w http.ResponseWriter) {
		w.Header().Del("Access-Control-Allow-Origin")
		w.Header().Set("Vary", "Cookie")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	})).ServeHTTP(recorder, get())
	header := recorder.Header()
	if header.Get("Access-Control-Allow-Origin") != "https://ui.example.test" ||
		header.Get("Vary") != "Origin" || header.Get("Cache-Control") != "" {
		t.Errorf("after a panic: Access-Control-Allow-Origin %q, Vary %q, Cache-Control %q",
			header.Get("Access-Control-Allow-Origin"), header.Get("Vary"),
			header.Get("Cache-Control"))
	}
}

// A 103 Early Hints response does not count as started, so the panic still gets
// a 500. This needs a real connection, because a recorder keeps the first
// status.
func TestAPanicAfterEarlyHintsIsAnswered500(t *testing.T) {
	server := httptest.NewServer(quiet().recoverPanics(panicking(func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusEarlyHints)
	})))
	defer server.Close()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		server.URL+apiBase+"/sources", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("after early hints the connection was aborted: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusInternalServerError {
		t.Errorf("status after early hints and a panic = %d, want 500", response.StatusCode)
	}
}
