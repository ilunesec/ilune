package store

import (
	"context"
	"errors"
	"testing"
)

func TestLockHasOneHolder(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	const key = SchedulerLockKey + 1 // apart from a scheduler a test may run
	first, err := s.TryLock(ctx, key)
	if err != nil || first == nil {
		t.Fatalf("first TryLock = %v, %v; want the lock", first, err)
	}
	if second, err := s.TryLock(ctx, key); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("second TryLock = %v, %v; want ErrLockHeld while it is held", second, err)
	}
	if err := first.Check(ctx); err != nil {
		t.Errorf("Check while held: %v", err)
	}
	if err := first.Release(ctx); err != nil {
		t.Fatalf("Release: %v", err)
	}
	again, err := s.TryLock(ctx, key)
	if err != nil || again == nil {
		t.Fatalf("TryLock after release = %v, %v; want the lock", again, err)
	}
	if err := again.Release(ctx); err != nil {
		t.Errorf("Release: %v", err)
	}
}

func TestLockLostWithItsSession(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	const key = SchedulerLockKey + 2
	held, err := s.TryLock(ctx, key)
	if err != nil || held == nil {
		t.Fatalf("TryLock = %v, %v", held, err)
	}
	t.Cleanup(func() { _ = held.Release(context.Background()) })
	var pid int32
	if err := held.conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatalf("read the backend: %v", err)
	}
	if _, err := s.pool.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatalf("end the lock's session: %v", err)
	}
	if err := held.Check(ctx); err == nil {
		t.Error("Check reported the lock held after its session ended")
	}
	other, err := s.TryLock(ctx, key)
	if err != nil || other == nil {
		t.Fatalf("TryLock after the session ended = %v, %v; want the lock", other, err)
	}
	_ = other.Release(ctx)
}
