package ingest

import (
	"crypto/sha256"
	"fmt"

	"github.com/ilunesec/ilune/record"
)

// withoutEarlierScopes removes any earlier scopes that the stream sent. Only
// ingestion sets them, from the stored record.
func withoutEarlierScopes(line record.Line) record.Line {
	entry, ok := line.(record.SecretEntry)
	if !ok || entry.EarlierAccessScopes == nil {
		return line
	}
	entry.EarlierAccessScopes = nil
	return entry
}

// keepEarlierScopes keeps access that an earlier run found. It applies if this
// run could not read an entry's inherited access. The stored access scopes that
// this run did not read are added to the entry and marked as earlier.
func keepEarlierScopes(in incoming, stored []byte) (incoming, error) {
	entry, ok := in.line.(record.SecretEntry)
	if !ok || !entry.InheritedAccessUnread {
		return in, nil
	}
	var before struct {
		AccessScopes []string `json:"access_scopes"`
	}
	if err := unmarshal(stored, &before); err != nil {
		return in, fmt.Errorf("read the stored access scopes of %q: %w", in.key, err)
	}
	entry.AccessScopes, entry.EarlierAccessScopes = mergeScopes(before.AccessScopes,
		entry.AccessScopes)
	if entry.EarlierAccessScopes == nil {
		return in, nil
	}
	content, err := marshal(entry)
	if err != nil {
		return in, err
	}
	hash := sha256.Sum256(content)
	in.line, in.content, in.hash = entry, content, hash[:]
	return in, nil
}

// mergeScopes adds the stored scopes that this run did not read to the scopes it
// did read. It also returns the added ones as earlier.
//
// The stored order is kept, so that a repeat of the same run changes nothing. A
// new scope goes after the scope it follows in this run's read. It also goes
// after the earlier scopes there that sort before it, because the connector sorts
// scopes that have no known order.
//
// An upload line can list thousands of scopes, so the work must grow linearly
// with their number.
func mergeScopes(stored, read []string) (merged, earlier []string) {
	stored, earlier = keptScopes(stored, read)
	if earlier == nil {
		return read, nil
	}
	isEarlier, wasStored := setOf(earlier), setOf(stored)
	list := newScopeList(stored)
	previous := scopeListHead
	for _, scope := range read {
		if _, ok := wasStored[scope]; !ok {
			list.insertAfter(list.pastEarlier(previous, scope, isEarlier), scope)
		}
		previous = list.node[scope]
	}
	return list.slice(), earlier
}

// keptScopes returns the stored scopes to keep, without duplicates, and which of
// them this run did not read. It drops earlier scopes that would take the entry
// over record.MaxScopes, so that the entry does not grow with every run.
// inherited_access_unread stays set, which shows that the list may be incomplete.
func keptScopes(stored, read []string) (kept, earlier []string) {
	wasRead := setOf(read)
	room := record.MaxScopes - len(read)
	seen := make(map[string]struct{}, len(stored))
	for _, scope := range stored {
		if _, twice := seen[scope]; twice {
			continue
		}
		seen[scope] = struct{}{}
		if _, ok := wasRead[scope]; ok {
			kept = append(kept, scope)
		} else if len(earlier) < room {
			kept, earlier = append(kept, scope), append(earlier, scope)
		}
	}
	return kept, earlier
}

// scopeList is a linked list, so that inserting a scope does not move the others.
type scopeList struct {
	scopes []string
	next   []int
	node   map[string]int
}

const (
	scopeListHead = 0
	scopeListEnd  = -1
)

func newScopeList(scopes []string) *scopeList {
	list := &scopeList{
		scopes: make([]string, 1, len(scopes)+1),
		next:   []int{scopeListEnd},
		node:   make(map[string]int, len(scopes)),
	}
	after := scopeListHead
	for _, scope := range scopes {
		after = list.insertAfter(after, scope)
	}
	return list
}

func (l *scopeList) insertAfter(after int, scope string) int {
	node := len(l.scopes)
	l.scopes = append(l.scopes, scope)
	l.next = append(l.next, l.next[after])
	l.next[after] = node
	l.node[scope] = node
	return node
}

// pastEarlier returns the node to insert a new scope after. It starts at the node
// the scope follows in this run's read. It then skips the earlier scopes that
// sort before the new one.
func (l *scopeList) pastEarlier(after int, scope string, earlier map[string]struct{}) int {
	for next := l.next[after]; next != scopeListEnd; next = l.next[next] {
		if _, ok := earlier[l.scopes[next]]; !ok || l.scopes[next] >= scope {
			break
		}
		after = next
	}
	return after
}

func (l *scopeList) slice() []string {
	scopes := make([]string, 0, len(l.scopes)-1)
	for node := l.next[scopeListHead]; node != scopeListEnd; node = l.next[node] {
		scopes = append(scopes, l.scopes[node])
	}
	return scopes
}
