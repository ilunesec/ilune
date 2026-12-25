package ingest_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/record"
)

// stallAfterHeader sends the header line and then nothing.
type stallAfterHeader struct {
	header   []byte
	deadline time.Time
}

func (s *stallAfterHeader) SetReadDeadline(deadline time.Time) error {
	s.deadline = deadline
	return nil
}

func (s *stallAfterHeader) Read(p []byte) (int, error) {
	if len(s.header) > 0 {
		n := copy(p, s.header)
		s.header = s.header[n:]
		return n, nil
	}
	time.Sleep(time.Until(s.deadline))
	return 0, os.ErrDeadlineExceeded
}

// An upload that stops sending is cut off, its run ends and its place is freed.
func TestAnUploadThatStopsSendingIsCutOff(t *testing.T) {
	h := newHarness(t)
	h.service.SetTimeouts(20*time.Second, 200*time.Millisecond)
	h.mustUpload(scan{records: apps(2), coverage: complete()})
	file := h.file(scan{records: apps(2), coverage: complete()})
	stream := &stallAfterHeader{header: file[:bytes.IndexByte(file, '\n')+1]}
	started := time.Now()
	result, err := h.service.Upload(context.Background(), ingest.Upload{
		Workspace: h.workspace, Source: h.source, Actor: "test", Stream: stream,
		ReadDeadline: stream.SetReadDeadline,
	})
	h.clock = h.clock.Add(time.Hour)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("the stalled upload took %v, want it cut off at the idle timeout", took)
	}
	if result.Outcome != record.OutcomeFailed ||
		!strings.Contains(result.Problem, "sent nothing for too long") {
		t.Errorf("outcome %q, problem %q; want failed, saying the upload sent nothing",
			result.Outcome, result.Problem)
	}
	if state := h.runState(result.Run); state == "running" {
		t.Error("the cut-off upload left its run running")
	}
	h.mustUpload(scan{records: apps(2), coverage: complete()})
}
