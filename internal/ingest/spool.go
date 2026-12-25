package ingest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// spoolPattern is the name pattern of spool files. RemoveStaleSpools removes the
// files that match it.
const spoolPattern = "ilune-upload-*.ndjson"

// spool keeps the data records of an upload on disk while the stream is verified.
// Nothing is stored from a stream that fails, and a large upload is not held in
// memory. The file is in the temporary directory, which TMPDIR sets.
type spool struct {
	file   *os.File
	writer *bufio.Writer
	// add refuses a line that would take size past limit.
	size, limit int64
}

func newSpool() (*spool, error) {
	file, err := os.CreateTemp("", spoolPattern)
	if err != nil {
		return nil, fmt.Errorf("create a spool file for the upload (set TMPDIR to a writable "+
			"directory with room for the largest upload): %w", err)
	}
	return &spool{file: file, writer: bufio.NewWriterSize(file, 1<<20), limit: maxSpoolBytes}, nil
}

func (s *spool) add(line []byte) error {
	s.size += int64(len(line)) + 1
	if s.size > s.limit {
		return fmt.Errorf("the run's records pass %d bytes, the most one run may store; "+
			"the source returned far more than a scan usually does, so check its warnings "+
			"and what it lists", s.limit)
	}
	if _, err := s.writer.Write(line); err != nil {
		return fmt.Errorf("spool the upload: %w", err)
	}
	if err := s.writer.WriteByte('\n'); err != nil {
		return fmt.Errorf("spool the upload: %w", err)
	}
	return nil
}

func (s *spool) replay() (*streamReader, error) {
	if err := s.writer.Flush(); err != nil {
		return nil, fmt.Errorf("spool the upload: %w", err)
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind the spooled upload: %w", err)
	}
	return newStreamReader(s.file), nil
}

func (s *spool) remove() error {
	return errors.Join(s.file.Close(), os.Remove(s.file.Name()))
}
