package server_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// deadlineRecorder records the read deadlines an upload sets on its
// connection.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
}

func (r *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deadlines = append(r.deadlines, deadline)
	return nil
}

func (*deadlineRecorder) SetWriteDeadline(time.Time) error { return nil }

// An upload gets short read deadlines, so that one that stops sending is cut
// off early. It has the whole upload time again between reads and after the
// last one.
func TestAnUploadSetsReadDeadlines(t *testing.T) {
	f := newInventoryFixture(t)
	stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1")
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads", bytes.NewReader(stream))
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("upload = %d, want 201: %s", recorder.Code, recorder.Body.String())
	}
	if len(recorder.deadlines) < 4 {
		t.Fatalf("read deadlines set = %v, want the upload's, the header's and a read's",
			recorder.deadlines)
	}
	whole := recorder.deadlines[0].Sub(started)
	if whole < ingest.UploadTimeout-time.Minute || whole > ingest.UploadTimeout+time.Minute {
		t.Errorf("first read deadline is %v away, want about %v", whole, ingest.UploadTimeout)
	}
	last := len(recorder.deadlines) - 1
	if away := recorder.deadlines[last].Sub(started); away < ingest.UploadTimeout-time.Minute {
		t.Errorf("read deadline after the stream ended is %v away, want about %v", away,
			ingest.UploadTimeout)
	}
	short := 0
	for _, deadline := range recorder.deadlines[1:last] {
		if deadline.Sub(started) <= 2*time.Minute {
			short++
		}
	}
	if short < 2 {
		t.Errorf("read deadlines = %v, want short ones for the header and for a read",
			recorder.deadlines)
	}
}

// readSignal signals on the first read. By then the upload counts as in
// progress.
type readSignal struct {
	io.Reader
	once    sync.Once
	reading chan struct{}
}

func (r *readSignal) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.reading) })
	return r.Reader.Read(p)
}

// A caller with the maximum number of uploads in progress gets 503 with
// Retry-After for one more.
func TestACallerOverItsUploadLimitIsAnsweredBusy(t *testing.T) {
	f := newInventoryFixture(t)
	var writers []*io.PipeWriter
	done := make(chan struct{}, 2)
	for range 2 {
		reader, writer := io.Pipe()
		writers = append(writers, writer)
		body := &readSignal{Reader: reader, reading: make(chan struct{})}
		request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
			"/api/v1/sources/"+f.source+"/uploads", body)
		request.Header.Set("Authorization", "Bearer "+aliceToken)
		request.Header.Set("Content-Type", "application/x-ndjson")
		go func() {
			f.handler.ServeHTTP(newUploadRecorder(), request)
			done <- struct{}{}
		}()
		<-body.reading
	}
	defer func() {
		for _, writer := range writers {
			_ = writer.CloseWithError(io.ErrUnexpectedEOF)
		}
		<-done
		<-done
	}()
	stream := f.stream([]record.Line{app(1, "billing")}, record.StatusComplete, "tenant-1")
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/sources/"+f.source+"/uploads", bytes.NewReader(stream))
	request.Header.Set("Authorization", "Bearer "+aliceToken)
	request.Header.Set("Content-Type", "application/x-ndjson")
	recorder := newUploadRecorder()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable ||
		!strings.Contains(recorder.Body.String(), "uploads in progress") ||
		recorder.Header().Get("Retry-After") != "30" {
		t.Errorf("third upload = %d %s (Retry-After %q), want 503 saying the caller has "+
			"uploads in progress, with Retry-After 30", recorder.Code, recorder.Body.String(),
			recorder.Header().Get("Retry-After"))
	}
}
