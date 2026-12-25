package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

// If the stored scopes cannot be read, the batch must fail. Otherwise the shorter
// list from this run would replace them.
func TestUnreadableStoredScopesStopTheBatch(t *testing.T) {
	entry := record.SecretEntry{
		Type: record.TypeSecretEntry, Key: "fake:entry", InheritedAccessUnread: true,
		AccessScopes: []string{"fake:entry"},
	}
	in := incoming{
		recordID: recordID{recordType: record.TypeSecretEntry, key: entry.Key}, line: entry,
	}
	_, err := keepEarlierScopes(in, []byte("{not json"))
	if err == nil || !strings.Contains(err.Error(), `"fake:entry"`) {
		t.Errorf("error = %v, want one naming the entry", err)
	}
}

// slowMerge is a simple version of mergeScopes. The test compares the two.
func slowMerge(stored, read []string) (merged, earlier []string) {
	for _, scope := range stored {
		if !slices.Contains(read, scope) {
			earlier = append(earlier, scope)
		}
	}
	if earlier == nil {
		return read, nil
	}
	merged = slices.Clone(stored)
	for i, scope := range read {
		if slices.Contains(stored, scope) {
			continue
		}
		at := 0
		if i > 0 {
			at = slices.Index(merged, read[i-1]) + 1
		}
		for at < len(merged) && slices.Contains(earlier, merged[at]) && merged[at] < scope {
			at++
		}
		merged = slices.Insert(merged, at, scope)
	}
	return merged, earlier
}

func arrangements(pool []string) [][]string {
	all := [][]string{{}}
	for i, scope := range pool {
		rest := slices.Concat(pool[:i], pool[i+1:])
		for _, tail := range arrangements(rest) {
			all = append(all, append([]string{scope}, tail...))
		}
	}
	return all
}

// The test tries every pair of stored and read lists made from five scopes.
func TestMergeScopesKeepsTheOrderRule(t *testing.T) {
	lists := arrangements([]string{"fake:a", "fake:b", "fake:c", "fake:d", "fake:e"})
	for _, stored := range lists {
		for _, read := range lists {
			merged, earlier := mergeScopes(stored, read)
			wantMerged, wantEarlier := slowMerge(stored, read)
			if !slices.Equal(merged, wantMerged) || !slices.Equal(earlier, wantEarlier) {
				t.Fatalf("mergeScopes(%q, %q) = %q, %q; want %q, %q",
					stored, read, merged, earlier, wantMerged, wantEarlier)
			}
		}
	}
}

func scopeKeys(prefix string, n int) []string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("fake:%s-%05d", prefix, i)
	}
	return keys
}

func TestMergeScopesAtTheLimitIsQuick(t *testing.T) {
	stored, read := scopeKeys("stored", 5_000), scopeKeys("read", 5_000)
	started := time.Now()
	merged, earlier := mergeScopes(stored, read)
	if took := time.Since(started); took > 500*time.Millisecond {
		t.Errorf("mergeScopes took %v at the scope limit, want well under a second", took)
	}
	if len(merged) != 10_000 || !slices.Equal(earlier, stored) {
		t.Errorf("mergeScopes gave %d scopes, %d earlier; want 10000, the 5000 stored",
			len(merged), len(earlier))
	}
}

// Without a limit, a stored entry would grow with every run. The scopes that were
// stored first are kept.
func TestMergeScopesKeepsEarlierScopesWithinTheLimit(t *testing.T) {
	stored, read := scopeKeys("stored", 8_000), scopeKeys("read", 4_000)
	merged, earlier := mergeScopes(stored, read)
	if len(merged) != record.MaxScopes || !slices.Equal(earlier, stored[:6_000]) {
		t.Errorf("mergeScopes gave %d scopes, %d earlier; want %d, the first 6000 stored",
			len(merged), len(earlier), record.MaxScopes)
	}
	merged, earlier = mergeScopes(stored, scopeKeys("read", record.MaxScopes))
	if len(merged) != record.MaxScopes || earlier != nil {
		t.Errorf("with %d scopes read, mergeScopes gave %d scopes, %d earlier; want only those read",
			record.MaxScopes, len(merged), len(earlier))
	}
}

func TestMergeScopesCarriesARepeatedStoredScopeOnce(t *testing.T) {
	stored := []string{"fake:a", "fake:b", "fake:a"}
	merged, earlier := mergeScopes(stored, []string{"fake:c"})
	if want := []string{"fake:a", "fake:b", "fake:c"}; !slices.Equal(merged, want) {
		t.Errorf("merged = %q, want %q", merged, want)
	}
	if want := []string{"fake:a", "fake:b"}; !slices.Equal(earlier, want) {
		t.Errorf("earlier = %q, want %q", earlier, want)
	}
}
