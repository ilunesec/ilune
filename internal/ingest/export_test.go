package ingest

import (
	"errors"
	"io"
	"time"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

func (s *Service) SetTimeouts(header, idle time.Duration) {
	s.headerTimeout, s.idleTimeout = header, idle
}

type InventoryStatistics = inventoryStatistics

func (s *Service) SetStatistics(statistics InventoryStatistics) {
	s.statistics = statistics
}

// Verified is the result of VerifyStream.
type Verified struct {
	Header   record.Header
	Counts   map[record.Type]int
	Warnings int
	// Spooled holds the data records as they would be stored.
	Spooled []record.Line
}

// VerifyStream checks a stream as Upload does after the run is created. It does
// not need a database.
func VerifyStream(stream io.Reader, meta sdk.Metadata) (verified Verified, err error) {
	reader := newStreamReader(stream)
	header, err := reader.header()
	if err != nil {
		return Verified{}, err
	}
	spooled, err := newSpool()
	if err != nil {
		return Verified{}, err
	}
	defer func() { err = errors.Join(err, spooled.remove()) }()
	got, err := verify(reader, newDeclaration(meta, header.Scope), spooled)
	if err != nil {
		return Verified{}, err
	}
	kept, err := replayAll(spooled)
	if err != nil {
		return Verified{}, err
	}
	return Verified{Header: header, Counts: got.counts, Warnings: got.warnings, Spooled: kept}, nil
}

// Stored reports whether Upload stores a data record.
func Stored(line record.Line) bool {
	usable, _ := usableDates(line)
	return usable != nil
}

func replayAll(spooled *spool) ([]record.Line, error) {
	replay, err := spooled.replay()
	if err != nil {
		return nil, err
	}
	var lines []record.Line
	for {
		line, _, err := replay.nextStored()
		if errors.Is(err, io.EOF) {
			return lines, nil
		}
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
}
