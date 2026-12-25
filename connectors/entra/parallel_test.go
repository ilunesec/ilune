package entra

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchEachKeepsOrderAndBoundsConcurrency(t *testing.T) {
	items := make([]int, 50)
	for i := range items {
		items[i] = i
	}
	var inFlight, peak atomic.Int32
	fetch := func(_ context.Context, n int) (int, error) {
		now := inFlight.Add(1)
		for {
			seen := peak.Load()
			if now <= seen || peak.CompareAndSwap(seen, now) {
				break
			}
		}
		// Later items finish first, so results in the order they finish would
		// be wrong.
		time.Sleep(time.Duration(50-n) * 100 * time.Microsecond)
		inFlight.Add(-1)
		return n * 10, nil
	}
	results, err := fetchEach(context.Background(), items, fetch)
	if err != nil {
		t.Fatalf("fetchEach: %v", err)
	}
	for i, got := range results {
		if got != i*10 {
			t.Fatalf("result %d = %d, want %d: results are not in item order", i, got, i*10)
		}
	}
	if got := peak.Load(); got > maxParallelRequests || got < 2 {
		t.Errorf("peak concurrency = %d, want between 2 and %d", got, maxParallelRequests)
	}
}

func TestFetchEachStopsAtTheFirstError(t *testing.T) {
	items := make([]int, 200)
	for i := range items {
		items[i] = i
	}
	boom := errors.New("graph failed")
	var started atomic.Int32
	_, err := fetchEach(context.Background(), items, func(ctx context.Context, n int) (int, error) {
		started.Add(1)
		if n == 3 {
			return 0, boom
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(5 * time.Millisecond):
			return n, nil
		}
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want the failure rather than the cancellations it caused", err)
	}
	if got := int(started.Load()); got >= len(items) {
		t.Errorf("all %d fetches started after an early failure", got)
	}
}

func TestFetchEachReportsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := fetchEach(ctx, []int{1, 2, 3}, func(context.Context, int) (int, error) { return 0, nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestFirstErrorPrefersRealFailures(t *testing.T) {
	boom := errors.New("boom")
	got := firstError([]error{nil, context.Canceled, boom, nil})
	if !errors.Is(got, boom) {
		t.Errorf("firstError = %v, want boom", got)
	}
	if got := firstError([]error{nil, nil}); got != nil {
		t.Errorf("firstError = %v, want nil", got)
	}
	onlyCancelled := slices.Repeat([]error{context.Canceled}, 2)
	if got := firstError(onlyCancelled); !errors.Is(got, context.Canceled) {
		t.Errorf("firstError = %v, want context.Canceled", got)
	}
}
