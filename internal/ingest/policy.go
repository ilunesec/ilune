package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// The limits for ingestion. The server, the upload queue, the spool file and the
// clean-up of abandoned runs all use these values, so that they stay consistent.
const (
	// MaxUploadBytes is the largest scan file that can be uploaded.
	MaxUploadBytes = 1 << 30
	// UploadTimeout limits reading and ingesting one upload, which can be large
	// and on a slow link.
	UploadTimeout = 30 * time.Minute
	// A run that stored nothing for abandonedAfter counts as abandoned. A live
	// upload ends within UploadTimeout, so twice that cannot be a live one.
	abandonedAfter = 2 * UploadTimeout
	// maxSpoolBytes is the most record data that one run can spool. An upload is
	// already limited to MaxUploadBytes, but a file read by ilune-server import
	// has no such limit.
	maxSpoolBytes = 2 * MaxUploadBytes
	// defaultUploadLimit is how many uploads can run at once. It also limits the
	// disk space their spool files take.
	defaultUploadLimit = 4
	// uploadQueueWait is how long an upload waits for a place before it fails
	// with ErrBusy. It is shorter than the CLI's one-minute idle limit and common
	// proxy timeouts, so that a waiting client gets the 503 answer.
	uploadQueueWait = 30 * time.Second
	// headerTimeout is how long an upload has to send its header line. The header
	// is read before the upload takes a place, so a caller that sends nothing
	// does not hold one.
	headerTimeout = 30 * time.Second
	// idleTimeout cuts off an upload that sends nothing for this long after its
	// header, so that it does not keep its place. It matches the CLI's idle
	// limit.
	idleTimeout = time.Minute
	// callerUploadLimit is how many uploads one caller, such as one scanner
	// token, can have at once, so that it cannot take every place.
	callerUploadLimit = 2
	// headerReadLimit is how many uploads can read a header, or hold one while
	// they wait for a place. A header line can be very long, so this limits
	// memory use however many callers there are.
	headerReadLimit = 16
)

// ErrBusy means that too many uploads are already running. Nothing was stored.
// The caller can try again soon.
var ErrBusy = errors.New("the control plane is ingesting as many scans as it can; " +
	"try again shortly")

// ErrCallerBusy means that this caller already has callerUploadLimit uploads in
// progress. Nothing was stored. The caller can try again when one of them ends.
var ErrCallerBusy = fmt.Errorf("this caller already has %d uploads in progress, the most "+
	"one caller may have; try again once one ends", callerUploadLimit)

// These errors end an upload that stalled or ran out of time. The caller sees
// only their text, because a network error would show the server's address.
var (
	errStalled   = errors.New("the upload sent nothing for too long")
	errOutOfTime = fmt.Errorf("the upload took longer than %s", UploadTimeout)
)

// enterCaller counts an upload for the caller, unless the caller is at
// callerUploadLimit. It returns a function that removes the count.
func (s *Service) enterCaller(caller string) (func(), error) {
	s.callersMu.Lock()
	defer s.callersMu.Unlock()
	if s.callers == nil {
		s.callers = map[string]int{}
	}
	if s.callers[caller] >= callerUploadLimit {
		return nil, ErrCallerBusy
	}
	s.callers[caller]++
	return func() {
		s.callersMu.Lock()
		defer s.callersMu.Unlock()
		s.callers[caller]--
		if s.callers[caller] == 0 {
			delete(s.callers, caller)
		}
	}, nil
}

// deadlineReader sets a read deadline on an upload. The header must arrive within
// the header timeout. Each later read must finish within the idle timeout. No
// deadline goes past the end of the upload.
type deadlineReader struct {
	stream io.Reader
	set    func(time.Time) error
	// idle is zero while the header is read.
	idle time.Duration
	end  time.Time
	// atEnd is true if the current deadline is the end of the upload.
	atEnd bool
}

// newDeadlineReader returns the upload's stream with read deadlines. If the
// upload cannot set deadlines, it returns the stream unchanged.
func newDeadlineReader(upload Upload, end time.Time) (io.Reader, *deadlineReader) {
	if upload.ReadDeadline == nil {
		return upload.Stream, nil
	}
	d := &deadlineReader{stream: upload.Stream, set: upload.ReadDeadline, end: end}
	return d, d
}

func (d *deadlineReader) setWithin(wait time.Duration) error {
	deadline := time.Now().Add(wait)
	d.atEnd = d.end.Before(deadline)
	if d.atEnd {
		deadline = d.end
	}
	return d.set(deadline)
}

func (d *deadlineReader) start(header time.Duration) error {
	return d.setWithin(header)
}

// Read applies the idle timeout once the header has been read. After each read it
// sets the deadline back to the end of the upload. The upload may wait longer
// than the idle timeout between reads, and a deadline that has passed cannot be
// moved.
func (d *deadlineReader) Read(p []byte) (int, error) {
	if d.idle > 0 {
		if err := d.setWithin(d.idle); err != nil {
			return 0, fmt.Errorf("set the upload's read deadline: %w", err)
		}
	}
	n, err := d.stream.Read(p)
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded) && d.atEnd:
		return n, errOutOfTime
	case errors.Is(err, os.ErrDeadlineExceeded):
		return n, errStalled
	case d.idle > 0:
		if setErr := d.set(d.end); setErr != nil {
			return n, fmt.Errorf("restore the upload's read deadline: %w", setErr)
		}
	}
	return n, err
}

// afterHeader removes the header deadline and turns on the idle timeout.
func (d *deadlineReader) afterHeader(idle time.Duration) error {
	d.idle = idle
	if err := d.set(d.end); err != nil {
		return fmt.Errorf("restore the upload's read deadline: %w", err)
	}
	return nil
}

func (s *Service) timeouts() (header, idle time.Duration) {
	header, idle = headerTimeout, idleTimeout
	if s.headerTimeout > 0 {
		header = s.headerTimeout
	}
	if s.idleTimeout > 0 {
		idle = s.idleTimeout
	}
	return header, idle
}

// takeUploadSlot waits for a place for one upload. It returns a function that
// frees the place.
func (s *Service) takeUploadSlot(ctx context.Context, wait time.Duration) (func(), error) {
	s.uploadSlotsOnce.Do(func() {
		limit := s.uploadLimit
		if limit <= 0 {
			limit = defaultUploadLimit
		}
		s.uploadSlots = make(chan struct{}, limit)
	})
	return takePlace(ctx, s.uploadSlots, wait)
}

// takeHeaderPlace waits for one of the places for reading a header. It returns a
// function that frees the place.
func (s *Service) takeHeaderPlace(ctx context.Context, wait time.Duration) (func(), error) {
	s.headerPlacesOnce.Do(func() { s.headerPlaces = make(chan struct{}, headerReadLimit) })
	return takePlace(ctx, s.headerPlaces, wait)
}

// takePlace waits for a place and returns a function that frees it. It returns
// ErrBusy if no place is free in time.
func takePlace(ctx context.Context, places chan struct{}, wait time.Duration) (func(), error) {
	// Check first, because select picks at random when a place is free and the
	// caller has also gone.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case places <- struct{}{}:
		return func() { <-places }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrBusy
	}
}
