package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUploadsBeyondTheLimitWaitThenAreRefused(t *testing.T) {
	ctx := context.Background()
	s := &Service{uploadLimit: 2}
	var releases []func()
	for range 2 {
		release, err := s.takeUploadSlot(ctx, time.Second)
		if err != nil {
			t.Fatalf("an upload within the limit: %v", err)
		}
		releases = append(releases, release)
	}
	if _, err := s.takeUploadSlot(ctx, 20*time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Fatalf("an upload over the limit = %v, want ErrBusy", err)
	}
	releases[0]()
	release, err := s.takeUploadSlot(ctx, time.Second)
	if err != nil {
		t.Fatalf("an upload after one ended: %v", err)
	}
	release()
	releases[1]()
}

func TestAWaitingUploadStopsWithItsCaller(t *testing.T) {
	s := &Service{uploadLimit: 1}
	release, err := s.takeUploadSlot(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.takeUploadSlot(ctx, time.Minute); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled wait = %v, want context.Canceled", err)
	}
}

func TestTheDefaultUploadLimit(t *testing.T) {
	s := &Service{}
	for i := range defaultUploadLimit {
		if _, err := s.takeUploadSlot(context.Background(), time.Second); err != nil {
			t.Fatalf("upload %d of %d: %v", i+1, defaultUploadLimit, err)
		}
	}
	if _, err := s.takeUploadSlot(context.Background(), 10*time.Millisecond); !errors.Is(err,
		ErrBusy) {
		t.Errorf("upload %d = %v, want ErrBusy", defaultUploadLimit+1, err)
	}
}

// stalledConn gives its data and then sends nothing. A read then waits for the
// deadline and fails like a network read.
type stalledConn struct {
	mu        sync.Mutex
	data      []byte
	deadline  time.Time
	deadlines []time.Time
}

func (c *stalledConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = deadline
	c.deadlines = append(c.deadlines, deadline)
	return nil
}

func (c *stalledConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.data) > 0 {
		n := copy(p, c.data)
		c.data = c.data[n:]
		c.mu.Unlock()
		return n, nil
	}
	deadline := c.deadline
	c.mu.Unlock()
	if deadline.IsZero() {
		return 0, errors.New("read with no deadline set")
	}
	time.Sleep(time.Until(deadline))
	return 0, os.ErrDeadlineExceeded
}

func stalledUpload(caller string, conn *stalledConn) Upload {
	return Upload{Actor: caller, Stream: conn, ReadDeadline: conn.SetReadDeadline}
}

// Uploads that send nothing must not take a place.
func TestStalledUploadsTakeNoPlace(t *testing.T) {
	s := &Service{headerTimeout: 200 * time.Millisecond}
	errs := make(chan error, defaultUploadLimit)
	for i := range defaultUploadLimit {
		go func() {
			_, err := s.Upload(context.Background(),
				stalledUpload(fmt.Sprintf("scanner-%d", i), &stalledConn{}))
			errs <- err
		}()
	}
	for range defaultUploadLimit {
		release, err := s.takeUploadSlot(context.Background(), 50*time.Millisecond)
		if err != nil {
			t.Fatalf("another caller's upload while %d stall: %v", defaultUploadLimit, err)
		}
		defer release()
	}
	for range defaultUploadLimit {
		err := <-errs
		if !errors.Is(err, ErrRefused) || !errors.Is(err, errStalled) ||
			strings.Contains(err.Error(), os.ErrDeadlineExceeded.Error()) {
			t.Errorf("a stalled upload = %v, want it refused at its header's deadline", err)
		}
	}
}

// The header deadline and each idle deadline must not go past the end of the
// upload.
func TestUploadReadsHaveDeadlines(t *testing.T) {
	end := time.Now().Add(300 * time.Millisecond)
	conn := &stalledConn{data: []byte("x")}
	reader, deadlines := newDeadlineReader(stalledUpload("a", conn), end)
	before := time.Now()
	if err := deadlines.start(100 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if got := conn.deadlines[0]; got.Before(before.Add(100*time.Millisecond)) ||
		got.After(time.Now().Add(100*time.Millisecond)) {
		t.Errorf("header deadline = %v, want 100ms from the start", got)
	}
	if _, err := reader.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if len(conn.deadlines) != 1 {
		t.Errorf("deadlines set while the header is read = %d, want only the first", len(conn.deadlines))
	}
	deadlines.idle = 2 * time.Hour
	if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, errOutOfTime) {
		t.Fatalf("a read that gets nothing by the upload's end = %v, want errOutOfTime", err)
	}
	if got := conn.deadlines[len(conn.deadlines)-1]; !got.Equal(end) {
		t.Errorf("idle deadline past the upload's end = %v, want the end %v", got, end)
	}
}

// The deadline is set back at the end of the stream, so that later work is not
// cut off.
func TestTheStreamsEndRestoresTheUploadsDeadline(t *testing.T) {
	end := time.Now().Add(time.Hour)
	conn := &stalledConn{}
	reader, deadlines := newDeadlineReader(
		Upload{Stream: &eofReader{}, ReadDeadline: conn.SetReadDeadline}, end)
	deadlines.idle = time.Minute
	if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read at the stream's end = %v, want io.EOF", err)
	}
	if got := conn.deadlines[len(conn.deadlines)-1]; !got.Equal(end) {
		t.Errorf("deadline after the stream's end = %v, want the upload's end %v", got, end)
	}
}

type eofReader struct{}

func (*eofReader) Read([]byte) (int, error) { return 0, io.EOF }

// A deadline that has passed cannot be moved. So it is set back after each read,
// because the upload may wait a long time between reads.
func TestTheIdleDeadlineHoldsOnlyDuringARead(t *testing.T) {
	end := time.Now().Add(time.Hour)
	conn := &stalledConn{data: []byte("xy")}
	reader, deadlines := newDeadlineReader(stalledUpload("a", conn), end)
	if err := deadlines.start(time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := deadlines.afterHeader(time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := conn.deadlines[len(conn.deadlines)-1]; !got.Equal(end) {
		t.Errorf("deadline after the header = %v, want the upload's end", got)
	}
	if _, err := reader.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	during := conn.deadlines[len(conn.deadlines)-2]
	if away := time.Until(during); away > time.Minute || away < 50*time.Second {
		t.Errorf("deadline during the read is %v away, want the idle timeout", away)
	}
	if got := conn.deadlines[len(conn.deadlines)-1]; !got.Equal(end) {
		t.Errorf("deadline after the read = %v, want the upload's end", got)
	}
}

func TestAnUploadWithoutADeadlineIsRefused(t *testing.T) {
	s := &Service{}
	upload := Upload{Actor: "a", Stream: &stalledConn{}, ReadDeadline: func(time.Time) error {
		return errors.New("connection closed")
	}}
	if _, err := s.Upload(context.Background(), upload); err == nil ||
		!strings.Contains(err.Error(), "read deadline") {
		t.Errorf("upload = %v, want an error about its read deadline", err)
	}
}

// One caller cannot take every place, even while its uploads are still sending
// headers.
func TestOneCallerCannotTakeEveryPlace(t *testing.T) {
	s := &Service{headerTimeout: 300 * time.Millisecond}
	errs := make(chan error, callerUploadLimit)
	for range callerUploadLimit {
		go func() {
			_, err := s.Upload(context.Background(), stalledUpload("scanner-a", &stalledConn{}))
			errs <- err
		}()
	}
	waitForCallers(t, s, "scanner-a", callerUploadLimit)
	started := time.Now()
	_, err := s.Upload(context.Background(), stalledUpload("scanner-a", &stalledConn{}))
	if !errors.Is(err, ErrCallerBusy) || time.Since(started) > 100*time.Millisecond {
		t.Errorf("an upload over the caller's limit = %v after %v, want ErrCallerBusy at once",
			err, time.Since(started))
	}
	leave, err := s.enterCaller("scanner-b")
	if err != nil {
		t.Fatalf("another caller's upload: %v", err)
	}
	leave()
	for range callerUploadLimit {
		if err := <-errs; err == nil {
			t.Error("a stalled upload succeeded")
		}
	}
	if len(s.callers) != 0 {
		t.Errorf("callers still counted after every upload ended: %v", s.callers)
	}
	leave, err = s.enterCaller("scanner-a")
	if err != nil {
		t.Fatalf("an upload after the caller's others ended: %v", err)
	}
	leave()
}

func waitForCallers(t *testing.T, s *Service, caller string, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		s.callersMu.Lock()
		got := s.callers[caller]
		s.callersMu.Unlock()
		if got == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s never had %d uploads in progress", caller, n)
}

// Header reads are limited for all callers together.
func TestHeaderReadsAreBounded(t *testing.T) {
	s := &Service{headerTimeout: 2 * time.Second}
	free, err := s.takeHeaderPlace(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	free()
	errs := make(chan error, headerReadLimit)
	for i := range headerReadLimit {
		go func() {
			_, err := s.Upload(context.Background(),
				stalledUpload(fmt.Sprintf("caller-%d", i), &stalledConn{}))
			errs <- err
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); len(s.headerPlaces) < headerReadLimit; {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d header reads started", len(s.headerPlaces), headerReadLimit)
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Upload(ctx, Upload{Actor: "another", Stream: untouchedStream{t}}); !errors.Is(
		err, context.DeadlineExceeded) {
		t.Errorf("an upload with every header place taken = %v, want it to wait", err)
	}
	for range headerReadLimit {
		if err := <-errs; err == nil {
			t.Error("a stalled upload succeeded")
		}
	}
}

func TestACancelledUploadReadsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Service{}
	if _, err := s.Upload(ctx, Upload{Actor: "a", Stream: untouchedStream{t}}); !errors.Is(err,
		context.Canceled) {
		t.Errorf("a cancelled upload = %v, want context.Canceled", err)
	}
}

type untouchedStream struct{ t *testing.T }

func (s untouchedStream) Read([]byte) (int, error) {
	s.t.Error("a cancelled upload read its file")
	return 0, errors.New("read")
}

func TestACancelledUploadTakesNoFreePlace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Service{}
	// Try many times, because select picks at random.
	for range 50 {
		if _, err := s.takeUploadSlot(ctx, time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled caller with a free place = %v, want context.Canceled", err)
		}
	}
}
