package entra

import (
	"context"
	"errors"
	"sync"
)

const (
	// maxParallelRequests limits the requests running at once, so that a large
	// tenant is read faster without hitting Graph's rate limit too hard.
	maxParallelRequests = 8
	// chunkSize limits how many objects' details are kept in memory at once.
	chunkSize = 256
)

// inChunks fetches the details of several items at once, but emits the items in
// their original order. The output is then the same on every run. It stops at
// the first error.
func inChunks[T, R any](
	s *scan, items []T, fetch func(context.Context, T) (R, error), emit func(T, R) error,
) error {
	for start := 0; start < len(items); start += chunkSize {
		chunk := items[start:min(start+chunkSize, len(items))]
		details, err := fetchEach(s.Ctx, chunk, fetch)
		if err != nil {
			return err
		}
		for i, item := range chunk {
			if err := emit(item, details[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

// fetchEach calls fetch for every item with at most maxParallelRequests in
// flight and returns the results in item order. After the first failure it
// starts no new requests and cancels those in flight.
func fetchEach[T, R any](
	ctx context.Context, items []T, fetch func(context.Context, T) (R, error),
) ([]R, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make([]R, len(items))
	errs := make([]error, len(items))
	slots := make(chan struct{}, maxParallelRequests)
	var wg sync.WaitGroup
	for i, item := range items {
		if !acquire(ctx, slots) {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			results[i], errs[i] = fetch(ctx, item)
			if errs[i] != nil {
				cancel()
			}
		})
	}
	wg.Wait()
	if err := firstError(errs); err != nil {
		return nil, err
	}
	return results, ctx.Err()
}

// acquire waits for a free slot. It returns false once ctx is done, even if a
// slot is free.
func acquire(ctx context.Context, slots chan struct{}) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// firstError returns the first real error, not the cancellations that the error
// caused.
func firstError(errs []error) error {
	var cancelled error
	for _, err := range errs {
		switch {
		case err == nil:
		case errors.Is(err, context.Canceled):
			cancelled = err
		default:
			return err
		}
	}
	return cancelled
}
