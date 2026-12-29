package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// run is the state of an upload once its run exists.
type run struct {
	workspace uuid.UUID
	source    uuid.UUID
	id        uuid.UUID
	attempt   uuid.UUID
	sequence  int64
	started   time.Time
	events    map[string]int
	baseline  map[record.Unit]bool
	// inserted counts the records stored for the first time. It includes usage
	// records and records of a first scan, which have no "appeared" event.
	inserted int
	// subjects are the identities whose grants or usage this run changed.
	// Findings of these identities in other sources must be evaluated again.
	subjects     map[string]bool
	scannerToken uuid.UUID
}

// eventCounts returns a copy, so that the caller cannot change the run's counts.
func (r *run) eventCounts() map[string]int {
	return maps.Clone(r.events)
}

// applyBatch stores one batch in a single transaction. The number of statements
// does not grow with the number of records. A batch that was already stored for
// this attempt is skipped.
func (s *Service) applyBatch(ctx context.Context, r *run, sequence int, batch []incoming) error {
	records := firstOfEach(batch)
	var stored tally
	err := s.Store.InWorkspace(ctx, r.workspace, func(q *db.Queries) error {
		if err := checkScanner(ctx, q, r); err != nil {
			return err
		}
		accepted, err := q.AcceptBatch(ctx, db.AcceptBatchParams{
			WorkspaceID: r.workspace, AttemptID: r.attempt,
			// G115: both are bounded, by the stream's batch count and by batchSize.
			Sequence: int32(sequence), RecordCount: int32(len(batch)), //nolint:gosec // see above
		})
		if err != nil {
			return fmt.Errorf("accept batch: %w", err)
		}
		if accepted == 0 {
			return nil
		}
		plan, err := r.plan(ctx, q, records)
		if err != nil {
			return err
		}
		stored = tally{
			events: plan.eventCounts(), inserted: len(plan.inserts), subjects: plan.subjects,
		}
		return r.write(ctx, q, plan, s.now())
	})
	if err != nil {
		return err
	}
	r.add(stored)
	return nil
}

type tally struct {
	events   map[string]int
	inserted int
	subjects []string
}

func (r *run) add(stored tally) {
	for event, count := range stored.events {
		r.events[event] += count
	}
	r.inserted += stored.inserted
	for _, key := range stored.subjects {
		r.subjects[key] = true
	}
}

func (r *run) changedSubjects() []string {
	return slices.Sorted(maps.Keys(r.subjects))
}

type recordID struct {
	recordType record.Type
	key        string
}

// incoming is a data record that is ready to be stored.
type incoming struct {
	recordID
	line     record.Line
	unit     record.Unit
	kind     string
	from, to string
	content  []byte
	hash     []byte
	version  int32
}

func prepare(line record.Line) (incoming, error) {
	line, _ = usableDates(withoutEarlierScopes(line))
	content, err := marshal(line)
	if err != nil {
		return incoming{}, err
	}
	hash := sha256.Sum256(content)
	unit, kind, from, to := describe(line)
	return incoming{
		recordID: recordID{recordType: line.LineType(), key: keyOf(line)},
		line:     line,
		unit:     unit, kind: kind, from: from, to: to, content: content, hash: hash[:],
	}, nil
}

// firstOfEach keeps only the first copy of a record that appears more than once
// in a batch. A copy in a later batch is ignored too.
func firstOfEach(batch []incoming) []incoming {
	seen := make(map[recordID]bool, len(batch))
	records := make([]incoming, 0, len(batch))
	for _, in := range batch {
		if seen[in.recordID] {
			continue
		}
		seen[in.recordID] = true
		records = append(records, in)
	}
	return records
}

type batchPlan struct {
	inserts  []incoming
	touches  []incoming
	updates  []incoming
	versions []incoming
	events   []change
	subjects []string
}

type change struct {
	RecordType string   `json:"record_type"`
	Key        string   `json:"key"`
	Event      string   `json:"event"`
	Fields     []string `json:"changed_fields"`
}

// plan works out what a batch writes: new records, unchanged records, changed
// records, versions and change events.
func (r *run) plan(ctx context.Context, q *db.Queries, records []incoming) (batchPlan, error) {
	existing, err := r.lock(ctx, q, records)
	if err != nil {
		return batchPlan{}, err
	}
	var p batchPlan
	for _, in := range records {
		row, found := existing[in.recordID]
		switch {
		case !found:
			// A unit that has never been complete has no earlier full read to
			// compare with, so its new records get no "appeared" event.
			baseline, err := r.isBaseline(ctx, q, in.unit)
			if err != nil {
				return batchPlan{}, err
			}
			p.insert(in, baseline)
		// A record that this run or a later one has already seen stays as it is.
		case row.LastSeenSequence >= r.sequence:
		default:
			if err := p.update(in, row); err != nil {
				return batchPlan{}, fmt.Errorf("compare %s %q: %w", in.recordType, in.key, err)
			}
		}
	}
	return p, nil
}

// lock returns the records of the batch that are already stored. They stay locked
// until the transaction ends.
func (r *run) lock(
	ctx context.Context, q *db.Queries, records []incoming,
) (map[recordID]db.LockRecordsRow, error) {
	types, keys := make([]string, len(records)), make([]string, len(records))
	for i, in := range records {
		types[i], keys[i] = string(in.recordType), in.key
	}
	rows, err := q.LockRecords(ctx, db.LockRecordsParams{
		SourceID: r.source, RecordTypes: types, Keys: keys,
	})
	if err != nil {
		return nil, fmt.Errorf("read the batch's stored records: %w", err)
	}
	existing := make(map[recordID]db.LockRecordsRow, len(rows))
	for _, row := range rows {
		existing[recordID{recordType: record.Type(row.RecordType), key: row.Key}] = row
	}
	return existing, nil
}

func (p *batchPlan) insert(in incoming, baseline bool) {
	in.version = 1
	p.inserts = append(p.inserts, in)
	p.subject(in)
	p.version(in)
	if !baseline {
		p.event(in, EventAppeared, nil)
	}
}

func (p *batchPlan) update(in incoming, row db.LockRecordsRow) error {
	in, err := keepEarlierScopes(in, row.Content)
	if err != nil {
		return err
	}
	if row.Presence == "absent" {
		p.event(in, EventReappeared, nil)
		p.subject(in)
	}
	if bytes.Equal(row.ContentHash, in.hash) {
		p.touches = append(p.touches, in)
		return nil
	}
	p.subject(in)
	in.version = row.Version + 1
	p.updates = append(p.updates, in)
	p.version(in)
	fields, err := changedFields(row.Content, in.content)
	if err != nil {
		return err
	}
	p.event(in, EventChanged, fields)
	return nil
}

// subject notes the identity if the record is one of its grants or its usage.
func (p *batchPlan) subject(in incoming) {
	switch {
	case in.recordType == record.TypeUsage:
		p.subjects = append(p.subjects, in.key)
	case in.recordType == record.TypeRelationship && in.kind == string(record.RelHasPermission):
		p.subjects = append(p.subjects, in.from)
	}
}

// version adds a history entry. Usage records have no history.
func (p *batchPlan) version(in incoming) {
	if in.recordType != record.TypeUsage {
		p.versions = append(p.versions, in)
	}
}

// event adds a change event. Usage records get none, because usage changes with
// every sign-in.
func (p *batchPlan) event(in incoming, event string, fields []string) {
	if in.recordType == record.TypeUsage {
		return
	}
	if fields == nil {
		fields = []string{}
	}
	p.events = append(p.events, change{
		RecordType: string(in.recordType), Key: in.key, Event: event, Fields: fields,
	})
}

func (p *batchPlan) eventCounts() map[string]int {
	counts := map[string]int{}
	for _, c := range p.events {
		counts[c.Event]++
	}
	return counts
}

func (r *run) isBaseline(ctx context.Context, q *db.Queries, unit record.Unit) (bool, error) {
	if baseline, ok := r.baseline[unit]; ok {
		return baseline, nil
	}
	params := db.GetUnitStatusParams{SourceID: r.source, Unit: string(unit)}
	first, err := q.GetUnitStatus(ctx, params)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	baseline := !first.Valid
	r.baseline[unit] = baseline
	return baseline, nil
}

// columns holds records as parallel arrays, which the batch statements take.
type columns struct {
	types, keys, units, kinds, froms, tos []string
	contents, hashes                      [][]byte
	versions                              []int32
}

func columnsOf(records []incoming) columns {
	c := columns{
		types: make([]string, len(records)), keys: make([]string, len(records)),
		units: make([]string, len(records)), kinds: make([]string, len(records)),
		froms: make([]string, len(records)), tos: make([]string, len(records)),
		contents: make([][]byte, len(records)), hashes: make([][]byte, len(records)),
		versions: make([]int32, len(records)),
	}
	for i, in := range records {
		c.types[i], c.keys[i], c.units[i], c.kinds[i] =
			string(in.recordType), in.key, string(in.unit), in.kind
		c.froms[i], c.tos[i] = in.from, in.to
		c.contents[i], c.hashes[i], c.versions[i] = in.content, in.hash, in.version
	}
	return c
}

func (r *run) write(ctx context.Context, q *db.Queries, p batchPlan, seenAt time.Time) error {
	if err := r.insertRecords(ctx, q, p.inserts, seenAt); err != nil {
		return err
	}
	if len(p.touches) > 0 {
		c := columnsOf(p.touches)
		err := q.TouchRecords(ctx, db.TouchRecordsParams{
			SourceID: r.source, RunID: r.id, Sequence: r.sequence, SeenAt: seenAt,
			RecordTypes: c.types, Keys: c.keys,
		})
		if err != nil {
			return fmt.Errorf("record sightings: %w", err)
		}
	}
	if len(p.updates) > 0 {
		c := columnsOf(p.updates)
		err := q.UpdateRecords(ctx, db.UpdateRecordsParams{
			SourceID: r.source, RunID: r.id, Sequence: r.sequence, SeenAt: seenAt,
			RecordTypes: c.types, Keys: c.keys, Units: c.units, Kinds: c.kinds,
			Contents: c.contents, ContentHashes: c.hashes, Versions: c.versions,
			FromKeys: c.froms, ToKeys: c.tos,
		})
		if err != nil {
			return fmt.Errorf("update changed records: %w", err)
		}
	}
	return r.writeHistory(ctx, q, p)
}

// insertRecords stores new records. It first creates the objects for their keys.
func (r *run) insertRecords(
	ctx context.Context, q *db.Queries, inserts []incoming, seenAt time.Time,
) error {
	if len(inserts) == 0 {
		return nil
	}
	c := columnsOf(inserts)
	objects := slices.Sorted(maps.Keys(setOf(c.keys)))
	err := q.EnsureObjects(ctx, db.EnsureObjectsParams{WorkspaceID: r.workspace, Keys: objects})
	if err != nil {
		return fmt.Errorf("create objects: %w", err)
	}
	err = q.InsertRecords(ctx, db.InsertRecordsParams{
		WorkspaceID: r.workspace, SourceID: r.source, RunID: r.id,
		Sequence: r.sequence, SeenAt: seenAt, RecordTypes: c.types, Keys: c.keys,
		Units: c.units, Kinds: c.kinds, Contents: c.contents, ContentHashes: c.hashes,
		FromKeys: c.froms, ToKeys: c.tos,
	})
	if err != nil {
		return fmt.Errorf("insert new records: %w", err)
	}
	return nil
}

func (r *run) writeHistory(ctx context.Context, q *db.Queries, p batchPlan) error {
	if len(p.versions) > 0 {
		c := columnsOf(p.versions)
		err := q.InsertVersions(ctx, db.InsertVersionsParams{
			WorkspaceID: r.workspace, SourceID: r.source, RunID: r.id,
			RecordTypes: c.types, Keys: c.keys, Versions: c.versions, Contents: c.contents,
		})
		if err != nil {
			return fmt.Errorf("record versions: %w", err)
		}
	}
	if len(p.events) == 0 {
		return nil
	}
	events, err := marshal(p.events)
	if err != nil {
		return err
	}
	err = q.InsertEvents(ctx, db.InsertEventsParams{
		WorkspaceID: r.workspace, SourceID: r.source, RunID: r.id, Events: events,
	})
	if err != nil {
		return fmt.Errorf("record change events: %w", err)
	}
	return nil
}

func setOf(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}
