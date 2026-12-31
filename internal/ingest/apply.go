package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk"
)

// batchSize is the most records stored in one transaction.
const batchSize = 1000

// batchBytes limits how much memory the records of one transaction can take. Each
// record counts as the length of the line it was read from plus the length of its
// encoded content.
//
// Both are counted because either can be much larger than the other. A list of
// empty texts is small as a line but large once decoded. A character such as "<"
// is one byte in a line but six in the encoded content. A record that is larger
// than batchBytes is stored alone.
const batchBytes = maxLineBytes

// Change events.
const (
	EventAppeared   = "appeared"
	EventChanged    = "changed"
	EventAbsent     = "absent"
	EventReappeared = "reappeared"
)

// ingest verifies the whole stream before it stores any record, so a stream that
// fails verification leaves the stored records as they were. If storing fails,
// the batches already stored are kept.
func (s *Service) ingest(
	ctx context.Context, r *run, stream *streamReader, declared declaration,
) (received, error) {
	spooled, err := newSpool()
	if err != nil {
		return newReceived(), err
	}
	defer func() {
		if err := spooled.remove(); err != nil {
			s.logger().Warn("remove the upload's spool file", "run", r.id, "error", err)
		}
	}()
	got, err := verify(stream, declared, spooled)
	if err != nil {
		return got, err
	}
	records, err := spooled.replay()
	if err != nil {
		return got, err
	}
	return got, s.store(ctx, r, records)
}

// verify checks every line of the stream and its trailer, and stores nothing in
// the database. It spools each data record's line as it arrived. Encoding a line
// again can make it longer than maxLineBytes. It could then not be read back,
// after earlier batches were already stored.
func verify(stream *streamReader, declared declaration, spooled *spool) (received, error) {
	got := newReceived()
	for {
		line, text, err := stream.nextWithText()
		if errors.Is(err, io.EOF) {
			return got, got.end(declared.scope)
		}
		if err != nil {
			return got, err
		}
		keep, err := got.collect(line, declared)
		if err != nil {
			return got, err
		}
		if keep {
			if err := spooled.add(text); err != nil {
				return got, err
			}
		}
	}
}

func (s *Service) store(ctx context.Context, r *run, records *streamReader) error {
	var batch []incoming
	batchCost, sequence := 0, 0
	for {
		line, size, err := records.nextStored()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read the spooled upload: %w", err)
		}
		in, err := prepare(line)
		if err != nil {
			return err
		}
		cost := size + len(in.content)
		if batchFull(len(batch), batchCost, cost) {
			if err := s.applyBatch(ctx, r, sequence, batch); err != nil {
				return err
			}
			s.refreshEarlyStatistics(ctx, r, sequence)
			sequence++
			// Cleared, so the slice's spare room keeps no stored record in memory.
			clear(batch)
			batch, batchCost = batch[:0], 0
		}
		batch = append(batch, in)
		batchCost += cost
	}
	if len(batch) == 0 {
		return nil
	}
	return s.applyBatch(ctx, r, sequence, batch)
}

// batchFull reports whether a batch has no room for another record. count and
// cost describe the batch, and next is the cost of the new record (see
// batchBytes).
func batchFull(count, cost, next int) bool {
	return count == batchSize || (count > 0 && cost+next > batchBytes)
}

// collect checks one line against the declaration and reports whether it is a
// data record to store.
func (got *received) collect(line record.Line, declared declaration) (bool, error) {
	if got.trailer != nil {
		return false, errors.New("the stream continues after its trailer")
	}
	switch typed := line.(type) {
	case record.Header:
		return false, errors.New("the stream has a second header")
	case record.Coverage:
		return false, got.assert(typed.Assertion, declared)
	case record.Warning:
		return false, got.warn(record.Bounded(typed).(record.Warning))
	case record.Trailer:
		got.trailer = &typed
	default:
		if err := declared.admit(line, got.asserted); err != nil {
			return false, fmt.Errorf("rejected %s %q: %w", line.LineType(), keyOf(line), err)
		}
		got.counts[line.LineType()]++
		got.owners.note(line)
		return got.keep(line), nil
	}
	return false, nil
}

// ownerStates says whether a stream's human owners carried an account state. A source gives
// the states with a permission for all of them or none.
type ownerStates struct{ human, stated bool }

func (o *ownerStates) note(line record.Line) {
	rel, ok := line.(record.Relationship)
	if !ok || rel.Rel != record.RelOwnedBy || rel.To.RefKind != record.RefHuman {
		return
	}
	o.human = true
	o.stated = o.stated || rel.To.AccountState != ""
}

// unread is nil if the stream had no human owner or the run failed, so that it says nothing.
func (o ownerStates) unread(outcome record.Outcome) *bool {
	if !o.human || outcome == record.OutcomeFailed {
		return nil
	}
	unread := !o.stated
	return &unread
}

func (got *received) assert(assertion record.Assertion, declared declaration) error {
	if err := declared.admitAssertion(assertion.Unit, got.asserted); err != nil {
		return err
	}
	got.assertions = append(got.assertions, assertion)
	got.asserted[assertion.Unit] = true
	return nil
}

// warn counts a warning and keeps it if fewer than maxStoredWarnings are kept. It
// refuses a total that is too large for an int. The total would wrap around,
// could then match the trailer's count, and would hide how many warnings the file
// has.
func (got *received) warn(warning record.Warning) error {
	if warning.Count > math.MaxInt-got.warnings {
		return errors.New("the warning lines count more warnings than an upload can hold")
	}
	got.warnings += warning.Count
	if len(got.warningLines) < maxStoredWarnings {
		got.warningLines = append(got.warningLines, warning)
	}
	return nil
}

// declaresRel reports whether the unit kind declares the relationship type. It
// returns true for any record that is not a relationship.
func declaresRel(kind sdk.UnitKind, line record.Line) bool {
	rel, ok := line.(record.Relationship)
	return !ok || kind.Emits(rel.Rel)
}

// declaration holds what each data record is checked against.
type declaration struct {
	meta      sdk.Metadata
	scope     []record.Unit
	requested scopeSet
}

func newDeclaration(meta sdk.Metadata, scope []record.Unit) declaration {
	return declaration{meta: meta, scope: scope, requested: newScopeSet(scope)}
}

// admitAssertion refuses coverage for a unit if:
//   - the connector did not declare it
//   - the header did not request it
//   - the stream already asserted it, because a unit that was both complete and
//     failed could be reconciled
func (d declaration) admitAssertion(unit record.Unit, asserted map[record.Unit]bool) error {
	kind, declared := d.meta.UnitKindOf(unit)
	switch {
	case !declared:
		return fmt.Errorf("the stream asserts coverage for %q, which connector %q does not declare",
			unit, d.meta.ID)
	case !d.requested.requested(kind, unit):
		return fmt.Errorf("the stream asserts coverage for %q, which its header did not request",
			unit)
	case asserted[unit]:
		return fmt.Errorf("the stream asserts coverage for %q more than once", unit)
	}
	return nil
}

// admit refuses a data record that the connector did not declare or the header
// did not request. A live scan makes the same checks.
func (d declaration) admit(line record.Line, asserted map[record.Unit]bool) error {
	if err := d.admitUnit(line, asserted); err != nil {
		return err
	}
	namespace, _, _ := strings.Cut(keyOf(line), ":")
	if !slices.Contains(d.meta.Namespaces, namespace) {
		return fmt.Errorf("key namespace %q is not declared by the connector", namespace)
	}
	identity, isIdentity := line.(record.Identity)
	if isIdentity && !slices.Contains(d.meta.IdentityKinds, identity.Kind) {
		return fmt.Errorf("identity kind %q is not declared by the connector", identity.Kind)
	}
	return d.meta.CheckAttributes(line.LineType(), attributesOf(line))
}

func (d declaration) admitUnit(line record.Line, asserted map[record.Unit]bool) error {
	unit, _, _, _ := describe(line)
	kind, declared := d.meta.UnitKindOf(unit)
	switch {
	case !declared:
		return fmt.Errorf("coverage unit %q is not declared by connector %q", unit, d.meta.ID)
	case !d.requested.requested(kind, unit):
		return fmt.Errorf("coverage unit %q is not in the header's scope", unit)
	case !slices.Contains(kind.Produces, line.LineType()):
		return fmt.Errorf("unit %q does not declare %s records", unit, line.LineType())
	case !declaresRel(kind, line):
		return fmt.Errorf("unit %q does not declare %s relationships", unit,
			line.(record.Relationship).Rel)
	case asserted[unit]:
		return fmt.Errorf("coverage for unit %q was already asserted", unit)
	}
	return nil
}

// changedFields returns the names of the fields that differ. Inside attributes
// and identifiers it names each entry, such as "attributes.privileged".
func changedFields(before, after []byte) ([]string, error) {
	var old, current map[string]any
	if err := unmarshal(before, &old); err != nil {
		return nil, err
	}
	if err := unmarshal(after, &current); err != nil {
		return nil, err
	}
	var fields []string
	for name := range union(old, current) {
		fields = append(fields, fieldChanges(name, old[name], current[name])...)
	}
	slices.Sort(fields)
	return fields, nil
}

func fieldChanges(name string, before, after any) []string {
	if reflect.DeepEqual(before, after) {
		return nil
	}
	nestedBefore, okBefore := before.(map[string]any)
	nestedAfter, okAfter := after.(map[string]any)
	if !okBefore && !okAfter {
		return []string{name}
	}
	var fields []string
	for entry := range union(nestedBefore, nestedAfter) {
		if !reflect.DeepEqual(nestedBefore[entry], nestedAfter[entry]) {
			fields = append(fields, name+"."+entry)
		}
	}
	return fields
}

func union(a, b map[string]any) map[string]struct{} {
	names := make(map[string]struct{}, len(a)+len(b))
	for name := range a {
		names[name] = struct{}{}
	}
	for name := range b {
		names[name] = struct{}{}
	}
	return names
}
