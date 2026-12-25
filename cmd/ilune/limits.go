package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// limits are how long ilune waits for the control plane. A stalled server or network then fails the
// command instead of hanging a pipeline.
type limits struct {
	// call bounds an API call other than the upload itself.
	call time.Duration
	// idle is how long sending the scan file may make no progress. A slow link that still sends is
	// not cut off.
	idle time.Duration
	// answer is how long to wait for the upload's answer after the whole file has been read. That
	// includes the seconds it takes to send what is still buffered to the server. The server has 30
	// minutes from the first byte to read and import an upload (ingest.UploadTimeout), and cannot
	// answer after that. So with a minute more, ilune never gives up on an upload that the server
	// may still finish.
	answer time.Duration
}

var defaultLimits = limits{call: time.Minute, idle: time.Minute, answer: 31 * time.Minute}

// errStalled and errNoAnswer are the causes an upload's context is cancelled with.
var (
	errStalled  = errors.New("stalled")
	errNoAnswer = errors.New("no answer")
)

// watchedBody is an upload body with time limits. It cancels the request if sending makes no
// progress for the idle limit. After the whole file is read, it cancels if no answer arrives within
// the answer limit. Read only records progress, and the timer checks it when it fires. Read
// therefore never races the timer or restarts it.
type watchedBody struct {
	body   io.Reader
	limits limits
	cancel context.CancelCauseFunc
	timer  *time.Timer

	mu      sync.Mutex
	last    time.Time // when a read last had data or reached the end of the file
	sent    bool      // the whole file has been read
	stopped bool
}

func newWatchedBody(body io.Reader, l limits, cancel context.CancelCauseFunc) *watchedBody {
	w := &watchedBody{body: body, limits: l, cancel: cancel, last: time.Now()}
	w.timer = time.AfterFunc(l.idle, w.check)
	return w
}

func (w *watchedBody) Read(p []byte) (int, error) {
	n, err := w.body.Read(p)
	if n > 0 || errors.Is(err, io.EOF) {
		w.mu.Lock()
		w.last = time.Now()
		w.sent = w.sent || errors.Is(err, io.EOF)
		w.mu.Unlock()
	}
	return n, err
}

// check cancels the upload if the current phase's limit has passed since the last
// progress, and otherwise waits for the time left.
func (w *watchedBody) check() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	limit, cause := w.limits.idle, errStalled
	if w.sent {
		limit, cause = w.limits.answer, errNoAnswer
	}
	if left := limit - time.Since(w.last); left > 0 {
		w.timer.Reset(left)
		return
	}
	w.cancel(cause)
}

// finished reports whether the whole file has been read for sending.
func (w *watchedBody) finished() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sent
}

// stop ends the watch once the upload has an answer or has failed.
func (w *watchedBody) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	w.timer.Stop()
}

// uploadError turns the error of an upload that a limit cancelled into a message with the server
// and the limit. A request that succeeded stays a success, even if a limit passed after the answer
// arrived.
func uploadError(ctx context.Context, err error, server string, l limits) error {
	// An answer arrived, so a limit that passed while reading it does not hide it.
	if _, answered := errors.AsType[apiError](err); err == nil || answered {
		return err
	}
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errStalled):
		return limitError{cause: errStalled, text: fmt.Sprintf("sending the scan to %s made no "+
			"progress for %s: the network, or the control plane receiving it, stopped; check "+
			"both and upload again", server, l.idle)}
	case errors.Is(cause, errNoAnswer):
		return limitError{cause: errNoAnswer, text: fmt.Sprintf("%s did not answer within %s "+
			"of receiving the whole scan, so the result is unknown; the run may be stored, so "+
			"check the run history before uploading again", server, l.answer)}
	default:
		return err
	}
}

// limitError is a call or upload that a time limit cancelled. Its message names the server and the
// limit. It unwraps to the cause, which decides whether to retry.
type limitError struct {
	cause error
	text  string
}

func (e limitError) Error() string { return e.text }

func (e limitError) Unwrap() error { return e.cause }

// callError rewrites an API call that its time limit cancelled into a message that names
// the server and the limit.
func callError(ctx context.Context, err error, server string, l limits) error {
	if err != nil && errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return limitError{cause: err, text: fmt.Sprintf("%s did not answer within %s; check "+
			"the control plane's address (server.url or --server) and that it is running",
			server, l.call)}
	}
	return err
}
